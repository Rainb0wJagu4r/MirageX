use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter};
use tauri_plugin_updater::UpdaterExt;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChangelogEntry {
    pub version: String,
    pub title: String,
    pub date: String,
    pub is_current: bool,
    pub highlights: Vec<String>,
    pub security_notes: Vec<String>,
    pub raw_markdown: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateCheckResult {
    pub has_update: bool,
    pub current_version: String,
    pub latest_version: String,
    pub release_date: Option<String>,
    pub release_notes: String,
    pub changelog_history: Vec<ChangelogEntry>,
    pub error: Option<String>,
    pub download_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateProgress {
    pub chunk: usize,
    pub total: Option<u64>,
    pub downloaded_bytes: u64,
    pub percent: Option<u8>,
}

/// Devuelve el historial oficial de versiones y novedades (Changelog) de MirageX.
pub fn get_changelog_entries() -> Vec<ChangelogEntry> {
    vec![
        ChangelogEntry {
            version: "v4.2.0".to_string(),
            title: "Quantum Microchip Branding, Cyber-Boot, Sentry Telemetry & Security Hardening".to_string(),
            date: "22 de Diciembre, 2026".to_string(),
            is_current: true,
            highlights: vec![
                "🎨 Nuevo logo cuántico, icono squircle para macOS y pantalla de arranque Tech Cyber-Boot de 3s.".to_string(),
                "🛡️ Endurecimiento integral SAST y SCA: actualización de Tauri 2.13.0, glib 0.22.11, zip 9.9.0 y serde_json 1.0.157.".to_string(),
                "📡 Telemetría de crashes y logs estructurados con Sentry (send_default_pii: false y sanitización de atributos).".to_string(),
                "👁️ Eliminación de deadlock en el hilo del Vigilante y mejoras de sanitización en frontend y comandos.".to_string(),
            ],
            security_notes: vec![
                "Remediación de vulnerabilidades SCA (zip, glib, cookie, rustls-webpki, serde_json) y SAST (CMDI, Path Traversal, Log Injection, XSS).".to_string(),
                "Cero PII ni secretos en telemetría de Sentry mediante before_send_log y server_name anonimizado.".to_string(),
            ],
            raw_markdown: "### MirageX v4.2.0\n- Nuevo logo cuántico y pantalla Cyber-Boot.\n- Endurecimiento SAST y SCA (Tauri 2.13.0, glib 0.22.11, zip 9.9.0, serde_json 1.0.157).\n- Integración de Sentry con logs estructurados sin PII.\n- Fix de deadlock en Vigilante.".to_string(),
        },
        ChangelogEntry {
            version: "v4.1.1".to_string(),
            title: "Vigilante Loop Fix, Name Fuzzing por Defecto, Keyfiles & Selector Bilingüe".to_string(),
            date: "20 de Octubre, 2026".to_string(),
            is_current: false,
            highlights: vec![
                "🌿 Rediseño Visual Completo (Botanical Zen & Obsidian Emerald Glow): motor dual de temas Claro y Oscuro con gradiente verde ambiental y persistencia.".to_string(),
                "📐 Vista de Cifrado Ancha (2 Columnas Horizontales): contenedor expandido a 980px con separación paralela de origen de archivo y controles criptográficos.".to_string(),
                "🌓 Selector de Tema Integrado: alternador interactivo Sol/Luna en la barra lateral junto al selector de idioma.".to_string(),
                "👁️ Fix crítico en Vigilante: resolución del bucle infinito cuando el origen y destino coinciden, con shredding seguro del original tras cifrar.".to_string(),
                "🛡️ Name Fuzzing activo por defecto en Vigilante: anonimización criptográfica inmediata ([sha256].wraith) preservando la integridad del nombre al descifrar.".to_string(),
                "🔑 Generador de Keyfiles integrado en Vigilante: creación asistida de archivos de clave con radar de entropía física del cursor.".to_string(),
                "🌐 Selector bilingüe en HUD: alternancia fluida entre Español (🇲🇽) e Inglés (🇺🇸) con traducciones dinámicas en toda la aplicación.".to_string(),
                "🧹 Purga completa de referencias de marcas externas en Vigilante.".to_string(),
                "🚀 Actualizador resiliente: fallback transparente con descarga directa del instalador nativo (.exe / .msi / .dmg / .AppImage).".to_string(),
            ],
            security_notes: vec![
                "Prevención de condiciones de carrera y auto-cifrado recursivo en carpetas vigiladas.".to_string(),
                "Aislamiento de claves de sesión en memoria con Zeroize CSPRNG.".to_string(),
            ],
            raw_markdown: "### MirageX v4.1.1\n- Fix de bucle en Vigilante.\n- Name Fuzzing por defecto en Vigilante.\n- Keyfiles en Vigilante.\n- Selector bilingüe 🇲🇽/🇺🇸.\n- Actualizador resiliente.".to_string(),
        },
        ChangelogEntry {
            version: "v4.1.0".to_string(),
            title: "Motor Vigilante, Name Fuzzing por Defecto, Respaldo Cloud & Menús OS".to_string(),
            date: "20 de Octubre, 2026".to_string(),
            is_current: false,
            highlights: vec![
                "👁️ Nueva pestaña principal 'VIGILANTE': Auto-cifrado continuo en segundo plano con polling atómico (1500ms).".to_string(),
                "🛡️ Name Fuzzing activo por defecto: anonimización criptográfica ([sha256].wraith) con restauración 100% íntegra del nombre original al descifrar.".to_string(),
                "🗄️ Modo Respaldo Nube en CIFRAR/DESCIFRAR: Blinded Hashes reproducibles y manifiesto maestro cifrado para Restic, Borg y rsync.".to_string(),
                "🖱️ Integración nativa de menús contextuales: Quick Actions en macOS Finder con banderas CLI (--args) y menú extendido con icono nobug.ico en Windows Explorer.".to_string(),
                "🧹 Auto-bloqueo y purga de RAM por inactividad: Zeroize CSPRNG de claves en memoria tras 5-60 min sin archivos.".to_string(),
                "📊 Registro de auditoría en vivo con exportación a formatos CSV y JSONL con hashes SHA-256.".to_string(),
                "📐 Auto-dimensionamiento de la interfaz: Velvet Cyber HUD fluido con media queries responsivas y límites 1200x800 base.".to_string(),
            ],
            security_notes: vec![
                "Name Fuzzing oculta nombres y extensiones a observadores y nubes sin filtrar metadatos.".to_string(),
                "Purga de memoria de claves de sesión (Zeroize) para prevención de ataques Cold-Boot y volcados de memoria.".to_string(),
                "Detección y sanitización contra inyecciones y desbordamientos en argumentos de menú contextual.".to_string(),
            ],
            raw_markdown: "### MirageX v4.1.0\n- Motor Vigilante permanente en tiempo real.\n- Name Fuzzing activo por defecto.\n- Modo Respaldo Nube Blinded Hashes.\n- Menú contextual nativo en macOS y Windows.\n- Auto-dimensionamiento responsivo Velvet HUD.".to_string(),
        },
        ChangelogEntry {
            version: "v4.0.2".to_string(),
            title: "Velvet HUD, In-App Auto-Updates, Bóvedas In-Memory & Centro de Orientación".to_string(),
            date: "18 de Octubre, 2026".to_string(),
            is_current: false,
            highlights: vec![
                "💡 Centro de Orientación Criptográfica interactivo con casos de uso prácticos (WhatsApp, Nube, Borrado).".to_string(),
                "🎨 Nueva paleta de diseño 'Velvet' (#313866, #50409A, #FF7BBF) conservando el morado neón (#b026ff) de MirageX.".to_string(),
                "📦 Sistema de Bóvedas Cifradas In-Memory (.wvault) multi-carpeta sin necesidad de instalar drivers en el kernel.".to_string(),
                "🔑 Generador de Keyfiles estándar VeraCrypt/Arcanum con radar de entropía física del cursor.".to_string(),
                "📲 Compartir contraseñas mediante Código QR local efímero de autodestrucción (Zero-Network).".to_string(),
                "🔄 Actualizador In-App multiplataforma (Windows, macOS, Linux) con visor de Changelog integrado.".to_string(),
            ],
            security_notes: vec![
                "Mezcla criptográfica de Keyfiles bit a bit idéntica a VeraCrypt con tabla CRC-32 IEEE 802.3 (polinomio 0xEDB88320).".to_string(),
                "Aislamiento de bóvedas contra ataques Tar-Slip y sanitización de Path Traversal.".to_string(),
                "Auto-cierre y purgado de memoria seguro en el visualizador QR.".to_string(),
            ],
            raw_markdown: "### MirageX v4.0.1\n- Centro de Orientación Criptográfica y Casos de Uso.\n- Bóvedas multi-archivo in-memory (.wvault).\n- Generador de Keyfiles VeraCrypt/Arcanum con radar de entropía.\n- Paleta Velvet con acentos neón.\n- Actualizador In-App transparente.".to_string(),
        },
        ChangelogEntry {
            version: "v4.0.0".to_string(),
            title: "Revolución Post-Cuántica (PQC) & Contenedores WRAITH v4".to_string(),
            date: "13 de Septiembre, 2026".to_string(),
            is_current: false,
            highlights: vec![
                "🛡️ Implementación de ML-KEM-768 y ML-KEM-1024 basados en el estándar oficial NIST FIPS 203 (Agosto 2024).".to_string(),
                "⚡ Cifrado Simétrico Autenticado AES-256-GCM AEAD procesado en chunks streaming de alta velocidad.".to_string(),
                "🔒 Función de derivación de claves Argon2id con 64 MB de memoria RAM contra ataques GPU y ASIC.".to_string(),
                "🌪️ Triturador forense de archivos con modos dedicados para SSD/NVMe (desgaste) y HDD magnéticos (DoD 5220.22-M).".to_string(),
            ],
            security_notes: vec![
                "Protección total contra 'Store Now, Decrypt Later' ante futuras computadoras cuánticas.".to_string(),
                "Detección instantánea de manipulación a nivel de bit con autenticación GCM Tag de 128 bits.".to_string(),
            ],
            raw_markdown: "### MirageX v4.0.0\n- Criptografía Post-Cuántica ML-KEM (Kyber) NIST FIPS 203.\n- Cifrado AEAD AES-256-GCM.\n- KDF Argon2id con resistencia a aceleración por hardware.\n- Triturador forense seguro.".to_string(),
        },
        ChangelogEntry {
            version: "v3.5.0".to_string(),
            title: "Integración de Sistema Operativo & Compatibilidad Universal".to_string(),
            date: "28 de Agosto, 2026".to_string(),
            is_current: false,
            highlights: vec![
                "🖱️ Menú contextual integrado en Windows Explorer (Acción rápida de cifrar/descifrar sin abrir cmd).".to_string(),
                "🍏 Acciones Rápidas y Servicios de Finder en macOS para archivos .wraith.".to_string(),
                "📂 Soporte para arrastrar y soltar (Drag & Drop) nativo sobre la ventana.".to_string(),
                "🔄 Herramienta de inspección forense y compatibilidad con versiones legacy .mirg v2.".to_string(),
            ],
            security_notes: vec![
                "Hardening del kernel con RLIMIT_CORE para impedir que se escriban volcados de memoria con claves.".to_string(),
            ],
            raw_markdown: "### MirageX v3.5.0\n- Menú contextual en Windows y macOS.\n- Drag & Drop nativo.\n- Compatibilidad retroactiva.".to_string(),
        },
    ]
}

#[tauri::command]
pub fn get_changelog_history_cmd() -> Vec<ChangelogEntry> {
    get_changelog_entries()
}

#[tauri::command]
pub async fn check_app_update_cmd(app: AppHandle) -> Result<UpdateCheckResult, String> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let history = get_changelog_entries();
    let latest_changelog_ver = history.first().map(|h| h.version.trim_start_matches('v').to_string()).unwrap_or_else(|| current_version.clone());

    #[cfg(target_os = "windows")]
    let platform_installer = format!("https://github.com/Rainb0wJagu4r/MirageX/releases/download/v{}/MirageX_{}_x64-setup.exe", latest_changelog_ver, latest_changelog_ver);
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    let platform_installer = format!("https://github.com/Rainb0wJagu4r/MirageX/releases/download/v{}/MirageX_{}_aarch64.dmg", latest_changelog_ver, latest_changelog_ver);
    #[cfg(all(target_os = "macos", not(target_arch = "aarch64")))]
    let platform_installer = format!("https://github.com/Rainb0wJagu4r/MirageX/releases/download/v{}/MirageX_{}_x64.dmg", latest_changelog_ver, latest_changelog_ver);
    #[cfg(target_os = "linux")]
    let platform_installer = format!("https://github.com/Rainb0wJagu4r/MirageX/releases/download/v{}/MirageX_{}_amd64.AppImage", latest_changelog_ver, latest_changelog_ver);
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    let platform_installer = format!("https://github.com/Rainb0wJagu4r/MirageX/releases/tag/v{}", latest_changelog_ver);

    match app.updater() {
        Ok(updater) => {
            match updater.check().await {
                Ok(Some(update)) => {
                    sentry::logger_info!(
                        miragex.domain = "updater",
                        miragex.operation = "check",
                        miragex.updater.has_update = true,
                        miragex.updater.current_version = current_version.as_str(),
                        miragex.updater.target_version = update.version.as_str(),
                        "App update available"
                    );
                    Ok(UpdateCheckResult {
                        has_update: true,
                        current_version,
                        latest_version: update.version.clone(),
                        release_date: update.date.map(|d| d.to_string()),
                        release_notes: update.body.unwrap_or_else(|| "Nuevas mejoras de seguridad y correcciones incluidas en esta versión.".to_string()),
                        changelog_history: history,
                        error: None,
                        download_url: Some(update.download_url.to_string()),
                    })
                }
                Ok(None) => {
                    let is_newer = latest_changelog_ver != current_version;
                    Ok(UpdateCheckResult {
                        has_update: is_newer,
                        current_version: current_version.clone(),
                        latest_version: if is_newer { latest_changelog_ver } else { current_version },
                        release_date: if is_newer { history.first().map(|h| h.date.clone()) } else { None },
                        release_notes: if is_newer { history.first().map(|h| h.highlights.join("\n")).unwrap_or_default() } else { String::new() },
                        changelog_history: history,
                        error: None,
                        download_url: if is_newer { Some(platform_installer) } else { None },
                    })
                }
                Err(e) => {
                    let is_newer = latest_changelog_ver != current_version;
                    sentry::logger_warn!(
                        miragex.domain = "updater",
                        miragex.operation = "check",
                        miragex.updater.fallback_available = is_newer,
                        miragex.error.message = e.to_string(),
                        "Upstream updater check failed"
                    );
                    Ok(UpdateCheckResult {
                        has_update: is_newer,
                        current_version: current_version.clone(),
                        latest_version: if is_newer { latest_changelog_ver } else { current_version },
                        release_date: if is_newer { history.first().map(|h| h.date.clone()) } else { None },
                        release_notes: if is_newer { history.first().map(|h| h.highlights.join("\n")).unwrap_or_default() } else { String::new() },
                        changelog_history: history,
                        error: if is_newer {
                            Some("Actualización detectada. Si el auto-reemplazo en caliente no procede debido a políticas de firma, puedes usar la descarga directa del instalador.".to_string())
                        } else {
                            Some(format!("No se pudo contactar el servidor de actualizaciones ({})", e))
                        },
                        download_url: if is_newer { Some(platform_installer) } else { None },
                    })
                }
            }
        }
        Err(e) => {
            let is_newer = latest_changelog_ver != current_version;
            Ok(UpdateCheckResult {
                has_update: is_newer,
                current_version: current_version.clone(),
                latest_version: if is_newer { latest_changelog_ver } else { current_version },
                release_date: if is_newer { history.first().map(|h| h.date.clone()) } else { None },
                release_notes: if is_newer { history.first().map(|h| h.highlights.join("\n")).unwrap_or_default() } else { String::new() },
                changelog_history: history,
                error: Some(format!("Error inicializando actualizador ({})", e)),
                download_url: if is_newer { Some(platform_installer) } else { None },
            })
        }
    }
}

#[tauri::command]
pub async fn install_app_update_cmd(app: AppHandle) -> Result<String, String> {
    let updater = app.updater().map_err(|e| format!("Error en updater: {}", e))?;
    let update_opt = updater.check().await.map_err(|e| format!("Error al verificar actualización: {}", e))?;

    if let Some(update) = update_opt {
        let app_handle = app.clone();
        let mut downloaded: u64 = 0;

        update.download_and_install(
            move |chunk, total| {
                downloaded += chunk as u64;
                let percent = total.map(|t| {
                    if t > 0 {
                        ((downloaded as f64 / t as f64) * 100.0).min(100.0) as u8
                    } else {
                        0
                    }
                });

                let _ = app_handle.emit("update-download-progress", UpdateProgress {
                    chunk,
                    total,
                    downloaded_bytes: downloaded,
                    percent,
                });
            },
            || {},
        ).await.map_err(|e| format!("Fallo durante la descarga/instalación: {}", e))?;

        let _ = app.emit("update-download-finished", ());
        Ok("Actualización descargada e instalada con éxito. Reinicia la aplicación para aplicar los cambios.".to_string())
    } else {
        Err("No hay ninguna actualización pendiente para instalar.".to_string())
    }
}

#[tauri::command]
pub fn restart_app_cmd(app: AppHandle) {
    app.restart();
}
