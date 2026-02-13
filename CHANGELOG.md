# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Planned
- Sistema de recomendaciones automáticas para reparar problemas de seguridad detectados
- Comandos PowerShell para activar Defender/Firewall
- Guías paso a paso para cerrar puertos sospechosos

## [1.0.0] - 2026-02-13

### Added
- Monitoreo de seguridad del sistema Windows
  - Estado de Windows Defender (activo, actualizado, último escaneo)
  - Estado del Firewall (3 perfiles: Dominio, Privado, Público)
  - Detección de puertos abiertos sospechosos
  - Análisis de procesos sospechosos (alto CPU/red, sin firma digital)
  - Monitoreo de conexiones activas no autorizadas
- Verificación de conectividad básica
  - Prueba de conexión a Internet
  - Medición de latencia
  - Verificación de estado del gateway
- Generación de reportes HTML profesionales
  - Diseño optimizado para email
  - Alertas clasificadas por nivel de criticidad (CRÍTICA/ALTA/MEDIA)
  - Compatible con navegadores modernos
- Sistema de configuración personalizable vía YAML
  - Hosts de prueba configurables
  - Umbrales de latencia personalizables
  - Lista de puertos sospechosos configurable
  - Umbrales de CPU y red ajustables
- Interfaz de línea de comandos (CLI)
  - Modo completo (seguridad + conectividad)
  - Modo solo seguridad (`--security`)
  - Salida personalizable (`--output`)
  - Control de apertura automática del reporte (`--no-open`)
  - Configuración personalizada (`--config`)
- Manejo de privilegios de administrador
  - Detección automática de privilegios
  - Advertencias claras sobre limitaciones
  - Opción de continuar sin privilegios admin
- Plan de pruebas completo con 15 casos de prueba
- Documentación completa (README, plan de despliegue)

### Security
- Verificación de privilegios de administrador antes de ejecutar
- Validación de configuración YAML
- Manejo seguro de errores y excepciones

[Unreleased]: https://github.com/TU_USUARIO/ntbk-security/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/TU_USUARIO/ntbk-security/releases/tag/v1.0.0
