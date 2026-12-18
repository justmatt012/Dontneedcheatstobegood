# Cheatsfucker

Escáner de ejecutores/inyectores (Matcha, Potassium, Synapse X, KRNL, Solara, Delta, etc.) para Roblox en Windows. Correlaciona lo que encuentra con las sesiones de Roblox para no acusar a alguien solo por tener un archivo guardado.

## Cómo correrlo (sin descargar nada)

1. Abre **PowerShell como administrador** (clic derecho → "Ejecutar como administrador").
2. Pega este comando completo y presiona Enter:

```
powershell -ExecutionPolicy Bypass -Command "& ([scriptblock]::Create((irm 'https://raw.githubusercontent.com/justmatt012/Dontneedcheatstobegood/main/Cheatsfucker.ps1').TrimStart([char]0xFEFF)))"
```

3. Espera a que termine. Al final se abre una ventana con el resultado:
   - **THIS USER IS CHEATING LMAO** → el cheat se ejecutó junto con Roblox.
   - **Cheats out instance** → hay cheats en la PC, pero no se usaron con Roblox.
   - **nada** → no hay prueba de Matcha, Potassium ni otros ejecutores conocidos.

Un reporte completo con todo el detalle queda guardado en el Escritorio como `reporte_scan_AAAAMMDD_HHMMSS.txt`.

## Alternativa: descargando el archivo

1. Descarga [`Cheatsfucker.ps1`](https://raw.githubusercontent.com/justmatt012/Dontneedcheatstobegood/main/Cheatsfucker.ps1) (clic derecho → Guardar como).
2. Botón derecho sobre el archivo → **Ejecutar con PowerShell**, o:

```
powershell -ExecutionPolicy Bypass -File .\Cheatsfucker.ps1
```

## Parámetros opcionales

| Parámetro | Qué hace |
|---|---|
| `-Margen 20` | Minutos antes/después de abrir Roblox que cuentan como "cerca" (por defecto 15) |
| `-SinUsn` | Omite el USN Journal (más rápido) |
| `-SinMemoria` | Omite la búsqueda de cadenas en memoria (más rápido) |
| `-SinHuellas` | Omite Amcache/Shimcache/SRUM (más rápido) |
| `-YaraExe ruta` | Ruta a `yara64.exe` para activar las reglas YARA |
| `-Reglas carpeta` | Carpeta con reglas `.yar` extra, y opcionalmente `claves.txt`, `hashes.txt` e `ignorar.txt` |

## Personalizar sin tocar el script

Crea una carpeta `reglas` junto al script (o pásala con `-Reglas`) y agrega:

- **`hashes.txt`** — tus propios hashes SHA256 conocidos, uno por línea: `hash,descripción`
- **`ignorar.txt`** — nombres de proceso que quieres que el escáner ignore (para tus falsos positivos), uno por línea
- **`claves.txt`** — cadenas extra a buscar en memoria, tratadas como entorno de ejecutor, una por línea
- **`*.yar`** — reglas YARA adicionales (necesita `-YaraExe`)

## Importante

- Ejecuta esto solo en tu propia PC, o con el consentimiento explícito de la persona que vas a revisar.
- Windows Defender puede marcar el script o bloquear alguna de las muestras que busca: es normal, porque el script contiene las cadenas y hashes de los cheats para poder detectarlos.
- El reporte es evidencia para revisar a mano, no un veredicto automático definitivo. Puede haber falsos positivos.
