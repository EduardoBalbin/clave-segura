// Pruebas de la lógica con el runner nativo de Node (node --test). No necesita instalar nada.
const test = require('node:test');
const assert = require('node:assert');
const { webcrypto } = require('node:crypto');
const {
  analizarContrasena, formatearTiempo, generarContrasena, sha1Hex, vecesFiltrada
} = require('../app.js');

test('una contraseña común es muy débil', () => {
  const r = analizarContrasena('123456');
  assert.strictEqual(r.esComun, true);
  assert.strictEqual(r.nivel, 'Muy débil');
});

test('una contraseña larga y variada es fuerte o muy fuerte', () => {
  const r = analizarContrasena('T9#vQm!2xLp$8rWz');
  assert.ok(r.puntaje >= 4, `puntaje obtenido: ${r.puntaje}`);
});

test('las secuencias bajan la entropía', () => {
  const conSecuencia = analizarContrasena('abcdefgh12');
  const sinSecuencia = analizarContrasena('qhzmtrwk94');
  assert.ok(conSecuencia.entropia < sinSecuencia.entropia);
});

test('formatearTiempo devuelve textos legibles', () => {
  assert.strictEqual(formatearTiempo(0.2), 'al instante');
  assert.match(formatearTiempo(120), /minutos/);
  assert.match(formatearTiempo(1e12), /siglos/);
});

test('el generador respeta la longitud y los grupos elegidos', () => {
  for (let i = 0; i < 200; i++) {
    const pwd = generarContrasena(
      { largo: 20, minus: true, mayus: true, num: true, sim: false, evitarAmbiguos: true },
      webcrypto
    );
    assert.strictEqual(pwd.length, 20);
    assert.match(pwd, /[a-z]/);
    assert.match(pwd, /[A-Z]/);
    assert.match(pwd, /[0-9]/);
    assert.doesNotMatch(pwd, /[^a-zA-Z0-9]/);
    assert.doesNotMatch(pwd, /[O0oIl1]/);
  }
});

test('el generador falla si no hay grupos', () => {
  assert.throws(() => generarContrasena({ largo: 10 }, webcrypto));
});

test('SHA-1 conocido', async () => {
  assert.strictEqual(await sha1Hex('password', webcrypto), '5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8');
});

test('k-anonimato: solo se envía el prefijo de 5 caracteres', async () => {
  let urlLlamada = '';
  const fetchFalso = async url => {
    urlLlamada = url;
    return { ok: true, text: async () => '1E4C9B93F3F0682250B6CF8331B7EE68FD8:9659365\r\nAAAA:1' };
  };
  const veces = await vecesFiltrada('password', webcrypto, fetchFalso);
  assert.strictEqual(urlLlamada, 'https://api.pwnedpasswords.com/range/5BAA6');
  assert.strictEqual(veces, 9659365);
});
