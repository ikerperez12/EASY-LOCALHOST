<#
.SYNOPSIS
Builds EASY-LOCALHOST v4.x Rust release binaries, SHA256SUMS.txt, and a CycloneDX SBOM.
#>
[CmdletBinding()]
param(
    [string] $OutDir = "dist",
    [switch] $Locked,
    [switch] $SkipBuild
)

$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
Push-Location $repoRoot

try {
    $resolvedOutDir = if ([System.IO.Path]::IsPathRooted($OutDir)) {
        $OutDir
    } else {
        Join-Path $repoRoot $OutDir
    }

    New-Item -ItemType Directory -Force -Path $resolvedOutDir | Out-Null

    if (-not $SkipBuild) {
        $buildArgs = @("build", "--release", "--bin", "EasyLocalhost", "--bin", "easy-localhost")
        if ($Locked) {
            $buildArgs += "--locked"
        }
        Write-Host "Running: cargo $($buildArgs -join ' ')"
        & cargo @buildArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Cargo release build failed with exit code $LASTEXITCODE"
        }
    }

    $targetReleaseDir = Join-Path $repoRoot "target\release"
    $binaries = @("EasyLocalhost.exe", "easy-localhost.exe")
    $producedArtifacts = New-Object System.Collections.Generic.List[string]

    foreach ($binName in $binaries) {
        $sourcePath = Join-Path $targetReleaseDir $binName
        if (-not (Test-Path $sourcePath)) {
            throw "Expected release binary not found: $sourcePath"
        }
        $destPath = Join-Path $resolvedOutDir $binName
        Copy-Item -Path $sourcePath -Destination $destPath -Force
        $producedArtifacts.Add($destPath)
    }

    foreach ($noticeName in @("LICENSE", "NOTICE")) {
        $destPath = Join-Path $resolvedOutDir $noticeName
        Copy-Item -LiteralPath (Join-Path $repoRoot $noticeName) -Destination $destPath -Force
        $producedArtifacts.Add($destPath)
    }

    $sbomPath = Join-Path $resolvedOutDir "EasyLocalhost-sbom.cdx.json"
    $sbomGenerated = $false

    # Prefer cargo-sbom or cargo-cyclonedx when installed in the environment.
    $null = & cargo sbom --version 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "Generating CycloneDX SBOM via cargo-sbom..."
        $sbomArgs = @("sbom", "--output-format", "cyclonedx_json_1_4")
        if ($Locked) {
            $sbomArgs += "--locked"
        }
        $sbomOutput = & cargo @sbomArgs
        if ($LASTEXITCODE -eq 0 -and $sbomOutput) {
            $sbomOutput | Out-File -FilePath $sbomPath -Encoding utf8
            $sbomGenerated = $true
        }
    }

    if (-not $sbomGenerated) {
        $null = & cargo cyclonedx --version 2>$null
        if ($LASTEXITCODE -eq 0) {
            Write-Host "Generating CycloneDX SBOM via cargo-cyclonedx..."
            $cdxDir = Join-Path $resolvedOutDir "_cdx_tmp"
            New-Item -ItemType Directory -Force -Path $cdxDir | Out-Null
            & cargo cyclonedx --format json --override-filename "EasyLocalhost-sbom" --all-features
            $candidateCdx = Join-Path $repoRoot "EasyLocalhost-sbom.cdx.json"
            if ($LASTEXITCODE -eq 0 -and (Test-Path $candidateCdx)) {
                Move-Item -Path $candidateCdx -Destination $sbomPath -Force
                $sbomGenerated = $true
            }
            if (Test-Path $cdxDir) {
                Remove-Item -Path $cdxDir -Recurse -Force
            }
        }
    }

    if (-not $sbomGenerated) {
        Write-Host "Generating CycloneDX 1.5 SBOM from cargo metadata..."
        $metaArgs = @("metadata", "--format-version", "1", "--filter-platform", "x86_64-pc-windows-msvc")
        if ($Locked) {
            $metaArgs += "--locked"
        }
        $metadataJson = & cargo @metaArgs
        if ($LASTEXITCODE -ne 0) {
            throw "Failed to collect cargo metadata for SBOM fallback"
        }

        $metadata = $metadataJson | ConvertFrom-Json
        $workspaceIds = @{}
        foreach ($id in $metadata.workspace_members) {
            $workspaceIds[$id] = $true
        }

        $components = New-Object System.Collections.Generic.List[object]
        $dependencies = New-Object System.Collections.Generic.List[object]

        $resolveNodes = @{}
        if ($metadata.resolve -and $metadata.resolve.nodes) {
            foreach ($node in $metadata.resolve.nodes) {
                $resolveNodes[$node.id] = $node.dependencies
            }
        }

        foreach ($pkg in $metadata.packages) {
            $bomRef = "pkg:cargo/$($pkg.name)@$($pkg.version)"
            $component = [ordered]@{
                type       = "library"
                "bom-ref"  = $bomRef
                name       = $pkg.name
                version    = $pkg.version
                purl       = $bomRef
            }
            if ($workspaceIds.ContainsKey($pkg.id)) {
                $component["type"] = "application"
            }
            if ($pkg.license) {
                $component["licenses"] = @(
                    [ordered]@{
                        expression = $pkg.license
                    }
                )
            }
            if ($pkg.repository) {
                $component["externalReferences"] = @(
                    [ordered]@{
                        type = "vcs"
                        url  = $pkg.repository
                    }
                )
            }
            $components.Add($component)

            $dependsOn = @()
            if ($resolveNodes.ContainsKey($pkg.id)) {
                $dependsOn = @(
                    foreach ($depId in $resolveNodes[$pkg.id]) {
                        $depPkg = $metadata.packages | Where-Object { $_.id -eq $depId } | Select-Object -First 1
                        if ($depPkg) {
                            "pkg:cargo/$($depPkg.name)@$($depPkg.version)"
                        }
                    }
                )
            }
            $dependencies.Add([ordered]@{
                ref       = $bomRef
                dependsOn = $dependsOn
            })
        }

        $bom = [ordered]@{
            bomFormat    = "CycloneDX"
            specVersion  = "1.5"
            serialNumber = "urn:uuid:$([guid]::NewGuid().ToString())"
            version      = 1
            metadata     = [ordered]@{
                timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
                tools     = @(
                    [ordered]@{
                        vendor  = "EASY-LOCALHOST"
                        name    = "generate-release-artifacts.ps1"
                        version = "4.0.0"
                    }
                )
                component = [ordered]@{
                    type    = "application"
                    name    = "EASY-LOCALHOST"
                    version = "4.0.0"
                    licenses = @(
                        [ordered]@{
                            expression = "MIT"
                        }
                    )
                }
            }
            components   = $components
            dependencies = $dependencies
        }

        $bom | ConvertTo-Json -Depth 10 | Out-File -FilePath $sbomPath -Encoding utf8
    }

    $producedArtifacts.Add($sbomPath)

    $checksumLines = New-Object System.Collections.Generic.List[string]
    foreach ($artifactPath in $producedArtifacts) {
        $fileName = [System.IO.Path]::GetFileName($artifactPath)
        $hash = (Get-FileHash -Path $artifactPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $checksumLines.Add("$hash  $fileName")
    }

    $checksumsPath = Join-Path $resolvedOutDir "SHA256SUMS.txt"
    $checksumLines | Out-File -FilePath $checksumsPath -Encoding ascii

    Write-Host "Release artifacts generated in ${resolvedOutDir}:"
    foreach ($line in $checksumLines) {
        Write-Host "  $line"
    }
}
finally {
    Pop-Location
}
