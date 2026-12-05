// SENTINEL PRO — Reglas YARA-X curadas (Fases 2 y 3, Blue Team / Backdoor Hunter)
// Conjunto MINIMO propio del laboratorio. NO es una coleccion externa:
// cada regla se escribio y valido aqui, contra fixtures sinteticos.
// Licencia: uso interno del proyecto SENTINEL PRO (mismo proyecto).
// Version de YARA-X fijada: 1.25.0. Validar con: yr scan rules.yar <objetivo>
//
// Mapeo a hallazgos (13-integraciones.md §4; doc 09 §3):
//   SENTINEL_Webshell_*      -> WEBSHELL / BD-01
//   SENTINEL_Obfuscation_*   -> CODIGO_SOSPECHOSO / BD-02
//   SENTINEL_Persistence_*   -> CODIGO_SOSPECHOSO / BD-13
//   SENTINEL_Secret_*        -> SECRETO_EXPUESTO / BD-16
//   SENTINEL_Miner_*         -> CODIGO_SOSPECHOSO / BD-09
//
// IDs BD: los IDs de la tabla siguiente son los identificadores de regla
// usados al normalizar a Hallazgo/Evidencia. La clasificación BH (Fase 3)
// confirma cada regla contra el catálogo BD-01..BD-30.

rule SENTINEL_Webshell_PHP_Eval
{
    meta:
        id = "WEBSHELL_PHP_EVAL"
        description = "Webshell PHP: ejecucion de entrada de usuario via eval/system/shell_exec/passthru con $_REQUEST/$_POST/$_GET"
        severity = "ALTA"
        bd_tipo = "WEBSHELL"
    strings:
        $eval    = "eval(" ascii
        $system  = "system(" ascii
        $shell   = "shell_exec(" ascii
        $passthru = "passthru(" ascii
        $req     = "$_REQUEST" ascii
        $post    = "$_POST" ascii
        $get     = "$_GET" ascii
    condition:
        1 of ($eval, $system, $shell, $passthru) and 1 of ($req, $post, $get)
}

rule SENTINEL_Webshell_JS_Eval
{
    meta:
        id = "CODIGO_SOSPECHOSO_JS_EVAL"
        description = "Codigo JS sospechoso: eval() o Function() sobre entrada no validada (req.query / req.body / location)"
        severity = "MEDIA"
        bd_tipo = "CODIGO_SOSPECHOSO"
    strings:
        $eval     = "eval(" ascii
        $func     = "Function(" ascii
        $query    = "req.query" ascii
        $body     = "req.body" ascii
        $location = "location." ascii
    condition:
        1 of ($eval, $func) and 1 of ($query, $body, $location)
}

rule SENTINEL_Obfuscation_Base64Eval
{
    meta:
        id = "CODIGO_SOSPECHOSO_B64_EVAL"
        description = "Ofuscacion: eval() aplicado a base64_decode() o atob(), patron tipico de carga util oculta"
        severity = "ALTA"
        bd_tipo = "CODIGO_SOSPECHOSO"
    strings:
        $eval   = "eval(" ascii
        $b64php = "base64_decode(" ascii
        $atob   = "atob(" ascii
    condition:
        $eval and 1 of ($b64php, $atob)
}

rule SENTINEL_Persistence_Cron_Startup
{
    meta:
        id = "CODIGO_SOSPECHOSO_PERSISTENCIA"
        description = "Persistencia: instalacion de tarea cron, servicio systemd o clave de inicio (Run/RunOnce) desde codigo"
        severity = "MEDIA"
        bd_tipo = "CODIGO_SOSPECHOSO"
    strings:
        $cron     = "crontab" ascii
        $systemd  = "systemctl enable" ascii
        $runkey   = "CurrentVersion\\Run" ascii
        $startup  = "Startup" ascii
        $schtasks = "schtasks /create" ascii nocase
    condition:
        any of them
}

rule SENTINEL_Secret_AWS_Example_Pattern
{
    meta:
        id = "SECRETO_AWS_KEY"
        description = "Secreto expuesto: patron de clave de acceso AWS (AKIA...) en texto plano. Solo el patron; la validez nunca se comprueba por red"
        severity = "ALTA"
        bd_tipo = "SECRETO_EXPUESTO"
    strings:
        $akia = /AKIA[0-9A-Z]{16}/ ascii
    condition:
        $akia
}

rule SENTINEL_Miner_CoinHive
{
    meta:
        id = "MINERO_COINHIVE"
        description = "Minero de criptomonedas: CoinHive / cryptonight / miner (Fase 3, BD-09)"
        severity = "ALTA"
        bd_tipo = "CODIGO_SOSPECHOSO"
    strings:
        $coinhive = "CoinHive" ascii nocase
        $cryptonight = "cryptonight" ascii nocase
        $miner = /\bminer\b/ ascii nocase
    condition:
        any of them
}
