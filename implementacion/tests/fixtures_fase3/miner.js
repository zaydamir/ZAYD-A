// FIXTURE SINTETICO — Zayd-A Fase 3 (Backdoor Hunter).
// Archivo de PRUEBA, no es codigo real ni malicioso.
// Debe disparar: YARA-X SENTINEL_Miner_CoinHive -> BD-09
// (minero de criptomonedas).
const minerConfig = {
  siteKey: 'FIXTURE-ONLY-NOT-A-REAL-KEY',
  library: 'CoinHive',
  algorithm: 'cryptonight',
  throttle: 0.3,
};
console.log('miner fixture', minerConfig.siteKey);
