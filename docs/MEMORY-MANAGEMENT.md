# EASY-LOCALHOST v4.x — Gestión Honesta de RAM y Limpieza Post-Sesión

> **Documento modular:** Sección 7 del [MASTER-ROADMAP.md](MASTER-ROADMAP.md) (con **Errata Vinculante v1.0 #10 & #15** integradas).

---

## 1. Regla Estricta de Secuencia (M7 `v4.1.0` -> M8 `v4.2.0`)

La Fase 3B / Hito M8 (`v4.2.0` — `easy-monitor`) **NO puede iniciarse** hasta que el Hito **M7** culminado en el release intermedio **`v4.1.0`** (gestión de sesiones de IA, hooks reales, Job Objects y detector conservador de huérfanos con su matriz independiente para Claude Code, Codex CLI, Orca y Antigravity) esté **validado y publicado**.

> **Principio rector #4:** *Primero garantizamos identificar exactamente qué cerramos y por qué; después medimos y recuperamos memoria con total honestidad.*

---

## 2. Regla de Honestidad en Métricas de RAM (3 Métricas Separadas Obligatorias)

### 2.1 Prohibición expresa
Queda **terminantemente prohibido** afirmar `"X GB de RAM liberados"` sumando únicamente `Private Bytes` o `Working Set` de los procesos terminados. En Windows:
* El `Working Set` incluye páginas compartidas (DLLs del SO, runtimes compartidos) que no quedan libres si otro proceso las mantiene mapeadas.
* La memoria privada puede estar parcialmente paginada (en archivo de paginación o comprimida en *Memory Compression*), por lo que cerrar un proceso reduce el *Commit Charge* pero no siempre aumenta de forma idéntica la *Available RAM* física inmediata.

### 2.2 Las 3 métricas separadas obligatorias en GUI y CLI
Tanto `easy-ui` como `easy-cli` (`status`, `reset`, reportes de cierre múltiple) **DEBEN mostrar siempre estas 3 métricas de forma independiente**:

| # | Métrica | Cómo se obtiene (`easy-windows::memory`) | Qué representa con exactitud |
|---|---|---|---|
| **1** | **Memoria privada atribuida a los procesos cerrados** | Suma de `PrivateUsage` / *Private Bytes* medida **justo antes** del cierre (con `ProcessIdentity` validado) | Huella privada que pertenecía a los procesos objetivo terminados. |
| **2** | **Delta de RAM física disponible del sistema** | `available_after - available_before` vía `GlobalMemoryStatusEx` (`ullAvailPhys`) | Cambio real medido en la RAM física disponible global de Windows tras el cierre (puede verse influido por actividad paralela del SO; se etiqueta explícitamente como delta del sistema). |
| **3** | **Delta de Commit Charge del sistema** | `commit_after - commit_before` vía `GetPerformanceInfo` / `GlobalMemoryStatusEx` (`CommitTotal` / `ullTotalPageFile - ullAvailPageFile`) | Reducción real de memoria comprometida global (carga del *commit limit* en Windows, clave cuando se agota el archivo de paginación). |

### 2.3 Honestidad técnica sobre `EmptyWorkingSet` y prohibición de bucles automáticos
* Llamar a `EmptyWorkingSet` (`SetProcessWorkingSetSizeEx` / `EmptyWorkingSet`) mueve páginas del *Working Set* activo hacia listas *Standby* / *Modified*, reduciendo el porcentaje aparente en gestores simples, pero **no libera memoria privada real**: si el proceso sigue activo y necesita esas páginas, Windows sufrirá *hard/soft page faults* para recargarlas, degradando el rendimiento.
* Por tanto, la recuperación real y prioritaria proviene de **cerrar procesos huérfanos, servidores olvidados y aplicaciones secundarias elegidas por el usuario**.
* **PROHIBIDO:** No existirá ningún temporizador o bucle automático en segundo plano que purgue *Working Sets* o listas de caché periódicamente.

---

## 3. Lectura de Métricas en Modo Humano vs. Modo Técnico

* **Modo Humano:**
  * *"RAM física disponible en Windows"*
  * *"Memoria usada por procesos de sesiones IA / restos"*
  * *"Memoria usada por apps en segundo plano"*
  * Tras una limpieza: presenta claramente las 3 cifras separadas sin exagerar resultados (*p. ej.:* `Memoria privada de procesos cerrados: 684 MB` | `Cambio en RAM disponible del sistema: +510 MB` | `Reducción de Commit Charge del sistema: -720 MB`).
* **Modo Técnico:** Expone `Private Bytes`, `Working Set` (y `USS` cuando aplique), `Available Physical RAM`, `System Commit Charge / Commit Limit` y `Standby / Modified`.

---

## 4. Modelo Escalonado en 3 Niveles

| Nivel | Nombre | Privilegios | Qué hace exactamente | Regla de uso y límites |
|---|---|---|---|---|
| **Nivel 1** | **Diagnóstico + Cierre Guiado + Smart Trim Selectivo** | Sin Admin (`asInvoker`) | 1) Desglosa consumo por sesión IA, puertos localhost y apps secundarias.<br>2) Ejecuta cierre seguro en 6 pasos reportando las **3 métricas separadas**.<br>3) Ofrece **Smart Trim manual** (`EmptyWorkingSet`) **únicamente sobre apps inactivas elegidas explícitamente por el usuario**, con texto explicativo honesto de sus efectos (*page faults* si la app vuelve a primer plano). | Modo estándar diario; 0 acciones automáticas en bucle. |
| **Nivel 2** | **Limpieza Avanzada de Caché del Sistema (Experimental)** | UAC puntual bajo demanda (`easy-windows::elevation`) | Invoca un helper puntual elevado que ejecuta `NtSetSystemInformation` (`MemoryPurgeLowPriorityStandbyList` / `MemoryFlushModifiedList`). | **Desactivado por defecto.** Solo se ejecuta bajo confirmación consciente del usuario con aviso explícito de que vaciar la *Standby List* puede causar micro-retrasos iniciales al recargar cachés de disco/apps. |
| **Nivel 3** | **Asistente "Limpieza Post-Sesión"** | Sin Admin (Nivel 2 opcional al final) | Flujo guiado unificado en 1 clic tras terminar una sesión de programación: muestra vista previa `dry-run` dividida en 3 bloques revisables -> ejecuta cierre seguro de 6 pasos -> reporta por separado las **3 métricas reales**. | Flujo principal de recuperación en `v4.2.0` (GUI y `easy-localhost reset`). |

---

## 5. Flujo del Asistente "Limpieza Post-Sesión" (Nivel 3)

1. **Bloque 1 — Restos de sesiones IA (`ConfirmedOrphan` / `Cierre recomendado`):**
   * Preselecciona únicamente procesos con estado `ConfirmedOrphan` (verificados tras ventana desde `event_detected_at` + multi-snapshot + señales combinadas, jamás `PPID` aislado ni ejecutable genérico solo).
   * Los procesos `SuspectedOrphan` (`Revisar`) aparecen desmarcados por defecto para decisión explícita; los `Protected` (`Protegido`) tienen el checkbox bloqueado.
2. **Bloque 2 — Servidores localhost olvidados:**
   * Lista servidores locales detectados cuya sesión asociada está cerrada o que el usuario decida incluir explícitamente (desmarcados si pertenecen a una sesión activa).
3. **Bloque 3 — Aplicaciones secundarias seleccionadas (`background-apps.toml`):**
   * Incluye únicamente aplicaciones marcadas previamente por el usuario en nivel **`Aplicación seleccionada`** (respetando siempre la allowlist inmutable de `easy-core`). Las apps en `Identificada` o `Protegida` no entran automáticamente.
4. **Vista previa `dry-run` obligatoria:** Muestra el árbol completo de `ProcessIdentity` a cerrar y advertencias contextuales antes de confirmar.
5. **Ejecución y Reporte Honesto:**
   * Captura `available_before`, `commit_before` y `private_attributed_total` justo antes de cerrar.
   * Ejecuta cierre seguro en 6 pasos (o cierre vía Job Object en sesiones `wrap`).
   * Captura `available_after` y `commit_after` tras estabilización breve y publica las **3 métricas separadas** en pantalla y en el log local de auditoría.
