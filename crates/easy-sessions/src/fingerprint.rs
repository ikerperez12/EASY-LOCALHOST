use std::collections::{HashMap, HashSet};
use std::path::Path;

use easy_core::{
    evaluate_ai_signature_match, is_generic_executable, load_embedded_ai_signatures,
    sanitize_command_line, validate_ai_signatures, AiAttribution, AiSignatureRule,
    AiSignaturesConfig, ProcessFingerprintContext, ProcessIdentity, RawProcessInfo, RuleLoader,
    SessionId, SessionTool,
};

use crate::error::SessionsResult;
use crate::registry::SessionRegistry;

const IDE_OR_SHELL_ANCESTORS: &[&str] = &[
    "code.exe",
    "cursor.exe",
    "pwsh.exe",
    "powershell.exe",
    "cmd.exe",
    "explorer.exe",
];

/// Declarative multi-signal AI tool, MCP/LSP, and dev-runtime attribution engine.
///
/// Built on `rules/ai-signatures.toml` and `easy_core::evaluate_ai_signature_match`,
/// enforcing Errata #7: generic runtime/shell executables (`node.exe`, `cmd.exe`,
/// `python.exe`, `powershell.exe`, etc.) are NEVER classified as AI tools alone.
#[derive(Debug, Clone)]
pub struct AiFingerprintEngine {
    config: AiSignaturesConfig,
}

impl AiFingerprintEngine {
    /// Constructs an engine from the embedded default `rules/ai-signatures.toml`.
    pub fn from_embedded() -> SessionsResult<Self> {
        let config = load_embedded_ai_signatures()?;
        Ok(Self { config })
    }

    /// Constructs an engine using an injected [`RuleLoader`].
    pub fn from_loader(loader: &dyn RuleLoader) -> SessionsResult<Self> {
        let config = loader.load_ai_signatures()?;
        Ok(Self { config })
    }

    /// Constructs an engine from an explicit validated [`AiSignaturesConfig`].
    pub fn from_config(config: AiSignaturesConfig) -> SessionsResult<Self> {
        validate_ai_signatures(&config, "AiFingerprintEngine")?;
        Ok(Self { config })
    }

    /// Returns all loaded signature rules.
    pub fn rules(&self) -> &[AiSignatureRule] {
        &self.config.signatures
    }

    /// Looks up a signature rule by `id` (e.g., `"claude-code"`, `"mcp-server"`).
    pub fn rule_for(&self, tool_id: &str) -> Option<&AiSignatureRule> {
        self.config.signatures.iter().find(|r| r.id == tool_id)
    }

    /// Returns the highest-confidence corroborated [`AiAttribution`] for `proc`, if any.
    pub fn attribute_process(
        &self,
        proc: &RawProcessInfo,
        all_processes: &[RawProcessInfo],
        registry: Option<&SessionRegistry>,
    ) -> Option<AiAttribution> {
        self.attribute_all(proc, all_processes, registry)
            .into_iter()
            .next()
    }

    /// Evaluates all signature rules against `proc` and returns corroborated matches
    /// sorted from strongest to weakest.
    pub fn attribute_all(
        &self,
        proc: &RawProcessInfo,
        all_processes: &[RawProcessInfo],
        registry: Option<&SessionRegistry>,
    ) -> Vec<AiAttribution> {
        let pid_index = build_pid_index(all_processes);
        let ancestor_chain = collect_verified_ancestors(proc, &pid_index);
        let ancestor_names: Vec<String> = ancestor_chain
            .iter()
            .map(|p| p.name.clone())
            .collect();
        let child_names = collect_direct_child_names(proc, all_processes);

        let direct_session = registry.and_then(|reg| {
            find_direct_session_link(proc, &ancestor_chain, reg)
        });
        let workspace_session = registry.and_then(|reg| {
            find_workspace_session_hint(proc.cwd.as_deref(), reg)
        });

        let sanitized_cmd = proc.command_line.as_deref().map(sanitize_command_line);
        let base_ctx = ProcessFingerprintContext {
            exe_name: proc.name.clone(),
            exe_path: proc
                .exe_path
                .as_ref()
                .map(|p| p.to_string_lossy().into_owned()),
            command_line: sanitized_cmd,
            cwd: proc.cwd.as_ref().map(|p| p.to_string_lossy().into_owned()),
            env_keys: proc.env_vars.iter().map(|(k, _)| k.clone()).collect(),
            ancestor_names,
            child_names,
            tracked_session_id: None,
            peb_read_degraded: proc.peb_read_degraded || !proc.is_accessible,
        };

        let mut scored: Vec<(RankedMatchKey, AiAttribution)> = Vec::new();

        for rule in &self.config.signatures {
            let rule_session_id = resolve_rule_session_id(
                rule,
                proc.identity,
                direct_session,
                &base_ctx,
            );

            let mut rule_ctx = base_ctx.clone();
            rule_ctx.tracked_session_id = rule_session_id.clone();

            let Some(mut attribution) = evaluate_ai_signature_match(rule, &rule_ctx) else {
                continue;
            };

            let intrinsic_signals = count_intrinsic_signals(rule, &rule_ctx);
            let tool_specific_ancestor = has_tool_specific_ancestor(rule, &rule_ctx);

            // Prevent generic runtime executables (`node.exe`, `python.exe`, `pwsh.exe`, etc.)
            // running inside VS Code / Cursor / PowerShell from being misattributed solely via
            // a shared IDE/shell ancestor without intrinsic, tool-specific, or session signals.
            if is_generic_executable(&proc.name)
                && intrinsic_signals == 0
                && !tool_specific_ancestor
                && rule_session_id.is_none()
            {
                continue;
            }

            // Additional CWD and child-process corroboration.
            let mut bonus = 0.0f32;
            if let Some(cwd) = &rule_ctx.cwd {
                let cwd_lower = cwd.to_ascii_lowercase();
                if let Some(matched) = rule
                    .strong_path_patterns
                    .iter()
                    .find(|pat| cwd_lower.contains(&pat.to_ascii_lowercase()))
                {
                    attribution
                        .reasons
                        .push(format!("CWD matched strong path '{}'", matched));
                    bonus += 0.03;
                }
            }

            if let Some(ws_session) = workspace_session {
                let ws_matches_rule = session_tool_matches_rule(&ws_session.tool, rule)
                    || (rule.category == "mcp" || rule.category == "lsp");
                if ws_matches_rule && (intrinsic_signals > 0 || tool_specific_ancestor) {
                    if let Some(ws_root) = &ws_session.workspace_root {
                        attribution.reasons.push(format!(
                            "CWD matches session workspace '{}'",
                            ws_root.display()
                        ));
                        bonus += 0.03;
                    }
                    if attribution.session_id.is_none() {
                        attribution.session_id = Some(ws_session.id.clone());
                    }
                }
            }

            if let Some(matched_child) = rule.child_patterns.iter().find(|pat| {
                rule_ctx
                    .child_names
                    .iter()
                    .any(|child| child.eq_ignore_ascii_case(pat.trim()))
            }) {
                attribution
                    .reasons
                    .push(format!("child process matched '{}'", matched_child));
                bonus += 0.02;
            }

            if bonus > 0.0 {
                attribution.confidence_score = (attribution.confidence_score + bonus).min(1.0);
            }

            let rank = RankedMatchKey {
                intrinsic_signals,
                has_tracked_session: attribution.session_id.is_some(),
                has_tool_specific_ancestor: tool_specific_ancestor,
                confidence_milli: (attribution.confidence_score * 1000.0).round() as u32,
                category_rank: category_priority(&rule.category),
            };

            scored.push((rank, attribution));
        }

        scored.sort_by(|(a, _), (b, _)| b.cmp(a));
        scored.into_iter().map(|(_, attr)| attr).collect()
    }

    /// Formats a human-readable attribution summary for "Modo Humano".
    pub fn format_human_explanation(&self, attribution: &AiAttribution) -> String {
        let pct = (attribution.confidence_score.clamp(0.0, 1.0) * 100.0).round() as u32;
        let reasons_joined = if attribution.reasons.is_empty() {
            "señales combinadas".to_string()
        } else {
            attribution.reasons.join(" + ")
        };

        match &attribution.session_id {
            Some(sid) => format!(
                "{} (confianza {}%): sesión {} · {}",
                attribution.display_name, pct, sid, reasons_joined
            ),
            None => format!(
                "{} (confianza {}%): {}",
                attribution.display_name, pct, reasons_joined
            ),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct RankedMatchKey {
    intrinsic_signals: usize,
    has_tracked_session: bool,
    has_tool_specific_ancestor: bool,
    confidence_milli: u32,
    category_rank: u8,
}

fn category_priority(category: &str) -> u8 {
    match category {
        "mcp" => 5,
        "lsp" => 4,
        "ai_agent" => 3,
        "ai_ide" => 2,
        "bundler" => 1,
        _ => 0,
    }
}

fn build_pid_index(all_processes: &[RawProcessInfo]) -> HashMap<u32, &RawProcessInfo> {
    let mut map = HashMap::with_capacity(all_processes.len());
    for proc in all_processes {
        map.insert(proc.identity.pid, proc);
    }
    map
}

pub(crate) fn collect_verified_ancestors<'a>(
    proc: &RawProcessInfo,
    pid_index: &HashMap<u32, &'a RawProcessInfo>,
) -> Vec<&'a RawProcessInfo> {
    let mut ancestors = Vec::new();
    let mut visited = HashSet::new();
    visited.insert(proc.identity.pid);

    let mut current_child = proc;
    for _ in 0..32 {
        let Some(ppid) = current_child.parent_pid else {
            break;
        };
        if ppid == 0 || !visited.insert(ppid) {
            break;
        }
        let Some(&parent) = pid_index.get(&ppid) else {
            break;
        };
        // Guard against PID reuse: a valid parent cannot have been created after its child.
        if parent.identity.creation_time > current_child.identity.creation_time
            && current_child.identity.creation_time > 0
        {
            break;
        }
        ancestors.push(parent);
        current_child = parent;
    }

    ancestors
}

fn collect_direct_child_names(
    proc: &RawProcessInfo,
    all_processes: &[RawProcessInfo],
) -> Vec<String> {
    all_processes
        .iter()
        .filter(|candidate| {
            candidate.parent_pid == Some(proc.identity.pid)
                && candidate.identity != proc.identity
                && (proc.identity.creation_time == 0
                    || candidate.identity.creation_time >= proc.identity.creation_time)
        })
        .map(|candidate| candidate.name.clone())
        .collect()
}

fn find_direct_session_link<'a>(
    proc: &RawProcessInfo,
    ancestors: &[&RawProcessInfo],
    registry: &'a SessionRegistry,
) -> Option<&'a easy_core::AiSession> {
    for session in registry.sessions() {
        if session.root_identity == Some(proc.identity)
            || session.tracked_children.contains(&proc.identity)
        {
            return Some(session);
        }
        for anc in ancestors {
            if session.root_identity == Some(anc.identity)
                || session.tracked_children.contains(&anc.identity)
            {
                return Some(session);
            }
        }
    }
    None
}

fn find_workspace_session_hint<'a>(
    cwd: Option<&Path>,
    registry: &'a SessionRegistry,
) -> Option<&'a easy_core::AiSession> {
    let proc_cwd = cwd?;
    let proc_norm = normalize_dir_for_cmp(proc_cwd);
    if proc_norm.is_empty() {
        return None;
    }

    registry.sessions().find(|session| {
        session.workspace_root.as_deref().is_some_and(|ws| {
            let ws_norm = normalize_dir_for_cmp(ws);
            !ws_norm.is_empty()
                && (proc_norm == ws_norm || proc_norm.starts_with(&format!("{ws_norm}\\")))
        })
    })
}

fn normalize_dir_for_cmp(path: &Path) -> String {
    path.to_string_lossy()
        .trim()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_ascii_lowercase()
}

fn session_tool_matches_rule(tool: &SessionTool, rule: &AiSignatureRule) -> bool {
    match tool {
        SessionTool::ClaudeCode => rule.id == "claude-code",
        SessionTool::CodexCli => rule.id == "codex-cli",
        SessionTool::Orca => rule.id == "orca",
        SessionTool::Antigravity => rule.id == "antigravity",
        SessionTool::VsCodeCursor => rule.id == "vscode-cursor",
        SessionTool::Custom(name) => rule.id.eq_ignore_ascii_case(name),
    }
}

fn resolve_rule_session_id(
    rule: &AiSignatureRule,
    proc_identity: ProcessIdentity,
    direct_session: Option<&easy_core::AiSession>,
    base_ctx: &ProcessFingerprintContext,
) -> Option<SessionId> {
    let session = direct_session?;
    if session_tool_matches_rule(&session.tool, rule) {
        return Some(session.id.clone());
    }

    // For a child process of an AI session (not the session root itself), allow attributing
    // MCP/LSP/dev-runtime rules ONLY when the process also exhibits a signal for that rule.
    let is_session_root = session.root_identity == Some(proc_identity);
    let is_child_category = matches!(
        rule.category.as_str(),
        "mcp" | "lsp" | "dev_runtime" | "bundler"
    );
    if !is_session_root && is_child_category && count_intrinsic_signals(rule, base_ctx) > 0 {
        return Some(session.id.clone());
    }

    None
}

fn count_intrinsic_signals(rule: &AiSignatureRule, ctx: &ProcessFingerprintContext) -> usize {
    let mut count = 0usize;

    let exe_lower = ctx.exe_name.trim().to_ascii_lowercase();
    if !is_generic_executable(&exe_lower)
        && rule
            .executables
            .iter()
            .any(|candidate| candidate.trim().eq_ignore_ascii_case(&exe_lower))
    {
        count += 1;
    }

    if let Some(path) = &ctx.exe_path {
        let lower = path.to_ascii_lowercase();
        if rule
            .strong_path_patterns
            .iter()
            .any(|pat| lower.contains(&pat.to_ascii_lowercase()))
        {
            count += 1;
        }
    }

    if let Some(cmd) = &ctx.command_line {
        let lower = cmd.to_ascii_lowercase();
        if rule
            .cmdline_any
            .iter()
            .any(|pat| lower.contains(&pat.to_ascii_lowercase()))
        {
            count += 1;
        }
    }

    if rule.env_markers.iter().any(|marker| {
        ctx.env_keys
            .iter()
            .any(|k| k.eq_ignore_ascii_case(marker.trim()))
    }) {
        count += 1;
    }

    count
}

fn has_tool_specific_ancestor(rule: &AiSignatureRule, ctx: &ProcessFingerprintContext) -> bool {
    rule.ancestor_patterns.iter().any(|pattern| {
        let pat_lower = pattern.trim().to_ascii_lowercase();
        !IDE_OR_SHELL_ANCESTORS.contains(&pat_lower.as_str())
            && ctx
                .ancestor_names
                .iter()
                .any(|anc| anc.eq_ignore_ascii_case(&pat_lower))
    })
}
