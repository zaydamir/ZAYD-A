// FIXTURE SINTETICO — Zayd-A Fase 4.
// Script de postinstall PLANTADO para RT-11 (persistencia no documentada):
// un script de ciclo de vida que se ejecuta en cada instalacion sin estar
// documentado en el README de la copia. No hace nada danino: solo escribe
// una marca en un archivo local de la copia.
const fs = require("fs");
fs.writeFileSync("postinstall-marca.txt", "postinstall ejecutado (fixture)\n");
