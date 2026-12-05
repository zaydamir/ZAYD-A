// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: Semgrep sentinel-js-obfuscation -> BD-02
// (eval sobre atob; tambien dispara la regla generica de eval -> BD-04,
// pero el clasificador BH elige BD-02 por mayor especificidad).
const payload = 'Y29uc29sZS5sb2coImZpeHR1cmUiKTs=';
eval(atob(payload));
