/**
 * ClaveSegura
 * Verificador de fuerza, revisión de filtraciones (k-anonimato) y generador criptográfico.
 * Todo el análisis ocurre en el navegador: la contraseña nunca se envía.
 */
'use strict';

/* =========================================================
 * 1. LÓGICA PURA (sin DOM, se puede probar con Node)
 * ========================================================= */

// Muestra corta de contraseñas muy usadas. En un sistema real se usaría una lista mucho más grande.
const CONTRASENAS_COMUNES = [
  '123456', '123456789', '12345678', 'password', 'contraseña', 'contrasena', 'qwerty',
  '111111', '123123', 'abc123', 'admin', 'admin123', 'iloveyou', 'teamo', 'peru123',
  'lima123', 'alianza', 'universitario', 'cristal', 'futbol', 'welcome', 'monkey',
  'dragon', 'letmein', 'princesa', 'superman', 'batman', '000000', '654321', 'qwerty123'
];

const SECUENCIAS = [
  'abcdefghijklmnopqrstuvwxyz',
  '0123456789',
  'qwertyuiop', 'asdfghjkl', 'zxcvbnm'
];

const GUESSES_POR_SEGUNDO = 1e10; // ataque fuera de línea con GPU (estimación)

/** Tamaño del "alfabeto" que usa la contraseña. */
function tamanoAlfabeto(pwd) {
  let pool = 0;
  if (/[a-z]/.test(pwd)) pool += 26;
  if (/[A-Z]/.test(pwd)) pool += 26;
  if (/[0-9]/.test(pwd)) pool += 10;
  if (/[^a-zA-Z0-9]/.test(pwd)) pool += 33;
  // Caracteres fuera de ASCII (ñ, tildes, emojis) amplían el alfabeto
  if (/[^\x00-\x7F]/.test(pwd)) pool += 64;
  return pool;
}

/** Cuenta caracteres que forman parte de repeticiones (aaa) o secuencias (abc, 123, qwe). */
function caracteresPredecibles(pwd) {
  const lower = pwd.toLowerCase();
  const marcados = new Array(lower.length).fill(false);

  // Repeticiones de 3 o más
  for (let i = 0; i + 2 < lower.length; i++) {
    if (lower[i] === lower[i + 1] && lower[i] === lower[i + 2]) {
      marcados[i] = marcados[i + 1] = marcados[i + 2] = true;
    }
  }
  // Secuencias de 3 o más (hacia adelante o hacia atrás)
  for (const seq of SECUENCIAS) {
    const reverso = [...seq].reverse().join('');
    for (const base of [seq, reverso]) {
      for (let i = 0; i + 2 < lower.length; i++) {
        if (base.includes(lower.slice(i, i + 3))) {
          marcados[i] = marcados[i + 1] = marcados[i + 2] = true;
        }
      }
    }
  }
  return marcados.filter(Boolean).length;
}

/** Analiza una contraseña y devuelve métricas y consejos. */
function analizarContrasena(pwd) {
  const largo = [...pwd].length;
  const pool = tamanoAlfabeto(pwd);
  const predecibles = caracteresPredecibles(pwd);
  const esComun = CONTRASENAS_COMUNES.includes(pwd.toLowerCase());

  // Los caracteres predecibles aportan solo el 25 % de su valor
  const largoEfectivo = Math.max(0, largo - predecibles * 0.75);
  let entropia = largo === 0 || pool === 0 ? 0 : largoEfectivo * Math.log2(pool);
  if (esComun) entropia = Math.min(entropia, 8); // está en diccionarios: se adivina al instante

  const segundos = Math.pow(2, entropia) / 2 / GUESSES_POR_SEGUNDO;

  let nivel, puntaje;
  if (largo === 0) { nivel = 'Sin contraseña'; puntaje = 0; }
  else if (entropia < 28) { nivel = 'Muy débil'; puntaje = 1; }
  else if (entropia < 40) { nivel = 'Débil'; puntaje = 2; }
  else if (entropia < 60) { nivel = 'Aceptable'; puntaje = 3; }
  else if (entropia < 80) { nivel = 'Fuerte'; puntaje = 4; }
  else { nivel = 'Muy fuerte'; puntaje = 5; }

  const consejos = [
    { ok: largo >= 12, texto: 'Usa al menos 12 caracteres' },
    { ok: /[a-z]/.test(pwd) && /[A-Z]/.test(pwd), texto: 'Combina mayúsculas y minúsculas' },
    { ok: /[0-9]/.test(pwd), texto: 'Incluye números' },
    { ok: /[^a-zA-Z0-9]/.test(pwd), texto: 'Incluye símbolos' },
    { ok: predecibles === 0, texto: 'Evita repeticiones (aaa) y secuencias (abc, 123, qwerty)' },
    { ok: !esComun, texto: 'No uses contraseñas comunes' }
  ];

  return { largo, pool, entropia: Math.round(entropia), segundos, nivel, puntaje, esComun, consejos };
}

/** Convierte segundos en un texto entendible. */
function formatearTiempo(segundos) {
  if (!isFinite(segundos) || segundos > 1e15 * 31536000) return 'más que la edad del universo';
  if (segundos < 1) return 'al instante';
  const unidades = [
    ['siglos', 3153600000], ['años', 31536000], ['días', 86400],
    ['horas', 3600], ['minutos', 60], ['segundos', 1]
  ];
  for (const [nombre, valor] of unidades) {
    if (segundos >= valor) {
      const n = Math.floor(segundos / valor);
      return `${n.toLocaleString('es-PE')} ${nombre}`;
    }
  }
  return 'al instante';
}

const JUEGOS = {
  minus: 'abcdefghijklmnopqrstuvwxyz',
  mayus: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
  num: '0123456789',
  sim: '!@#$%^&*()-_=+[]{};:,.?/'
};
const AMBIGUOS = /[O0oIl1|]/g;

/** Número aleatorio criptográfico y sin sesgo en [0, max). */
function enteroSeguro(max, cryptoObj) {
  const limite = Math.floor(0x100000000 / max) * max; // muestreo por rechazo
  const buf = new Uint32Array(1);
  let x;
  do {
    cryptoObj.getRandomValues(buf);
    x = buf[0];
  } while (x >= limite);
  return x % max;
}

/** Genera una contraseña con al menos un carácter de cada grupo elegido. */
function generarContrasena(opciones, cryptoObj) {
  const { largo, minus, mayus, num, sim, evitarAmbiguos } = opciones;
  const grupos = [];
  if (minus) grupos.push(JUEGOS.minus);
  if (mayus) grupos.push(JUEGOS.mayus);
  if (num) grupos.push(JUEGOS.num);
  if (sim) grupos.push(JUEGOS.sim);
  if (grupos.length === 0) throw new Error('Elige al menos un tipo de carácter');

  const limpios = grupos.map(g => (evitarAmbiguos ? g.replace(AMBIGUOS, '') : g));
  const todos = limpios.join('');

  const chars = limpios.map(g => g[enteroSeguro(g.length, cryptoObj)]);
  while (chars.length < largo) chars.push(todos[enteroSeguro(todos.length, cryptoObj)]);

  // Mezcla de Fisher-Yates con aleatoriedad segura
  for (let i = chars.length - 1; i > 0; i--) {
    const j = enteroSeguro(i + 1, cryptoObj);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** Hash SHA-1 en hexadecimal mayúscula (Web Crypto). */
async function sha1Hex(texto, cryptoObj) {
  const datos = new TextEncoder().encode(texto);
  const hash = await cryptoObj.subtle.digest('SHA-1', datos);
  return [...new Uint8Array(hash)].map(b => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

/**
 * Consulta Have I Been Pwned con k-anonimato.
 * Solo se envían los 5 primeros caracteres del hash; la comparación se hace aquí.
 * Devuelve cuántas veces aparece la contraseña en filtraciones (0 = no encontrada).
 */
async function vecesFiltrada(pwd, cryptoObj, fetchFn) {
  const hash = await sha1Hex(pwd, cryptoObj);
  const prefijo = hash.slice(0, 5);
  const sufijo = hash.slice(5);
  const resp = await fetchFn(`https://api.pwnedpasswords.com/range/${prefijo}`, {
    headers: { 'Add-Padding': 'true' } // respuestas de tamaño uniforme: más privacidad
  });
  if (!resp.ok) throw new Error(`La API respondió ${resp.status}`);
  const cuerpo = await resp.text();
  for (const linea of cuerpo.split('\n')) {
    const [suf, cuenta] = linea.trim().split(':');
    if (suf === sufijo) return parseInt(cuenta, 10);
  }
  return 0;
}

/* =========================================================
 * 2. INTERFAZ (solo se ejecuta en el navegador)
 * ========================================================= */

function iniciarInterfaz() {
  const $ = id => document.getElementById(id);
  const colores = ['#ef4444', '#ef4444', '#f97316', '#f59e0b', '#22c55e', '#16a34a'];

  const input = $('password');
  const resultadoFiltracion = $('filtracion-resultado');

  function actualizar() {
    const r = analizarContrasena(input.value);
    $('meter-bar').style.width = `${(r.puntaje / 5) * 100}%`;
    $('meter-bar').style.background = colores[r.puntaje];
    $('nivel').textContent = r.largo ? `Nivel: ${r.nivel}` : 'Escribe una contraseña para empezar.';
    $('s-largo').textContent = r.largo;
    $('s-entropia').textContent = `${r.entropia} bits`;
    $('s-tiempo').textContent = r.largo ? formatearTiempo(r.segundos) : '—';

    const lista = $('consejos');
    lista.replaceChildren(); // sin innerHTML: evita inyectar HTML
    if (r.largo) {
      for (const c of r.consejos) {
        const li = document.createElement('li');
        li.textContent = `${c.ok ? '✔' : '✘'} ${c.texto}`;
        if (c.ok) li.className = 'ok';
        lista.appendChild(li);
      }
    }
    resultadoFiltracion.textContent = '';
    resultadoFiltracion.className = '';
  }

  input.addEventListener('input', actualizar);

  $('toggle').addEventListener('click', e => {
    const visible = input.type === 'text';
    input.type = visible ? 'password' : 'text';
    e.currentTarget.textContent = visible ? 'Mostrar' : 'Ocultar';
    e.currentTarget.setAttribute('aria-pressed', String(!visible));
  });

  $('btn-filtracion').addEventListener('click', async e => {
    const boton = e.currentTarget;
    if (!input.value) {
      resultadoFiltracion.textContent = 'Primero escribe una contraseña.';
      return;
    }
    if (!window.crypto || !window.crypto.subtle) {
      resultadoFiltracion.textContent = 'Tu navegador necesita HTTPS (o localhost) para esta función.';
      return;
    }
    boton.disabled = true;
    resultadoFiltracion.textContent = 'Consultando…';
    try {
      const veces = await vecesFiltrada(input.value, window.crypto, window.fetch.bind(window));
      if (veces > 0) {
        resultadoFiltracion.textContent = `⚠ Apareció ${veces.toLocaleString('es-PE')} veces en filtraciones. No la uses.`;
        resultadoFiltracion.className = 'alerta';
      } else {
        resultadoFiltracion.textContent = '✔ No aparece en filtraciones conocidas.';
        resultadoFiltracion.className = 'exito';
      }
    } catch (err) {
      resultadoFiltracion.textContent = 'No se pudo consultar ahora. Revisa tu conexión e inténtalo de nuevo.';
      console.error(err);
    } finally {
      boton.disabled = false;
    }
  });

  // Generador
  const largo = $('largo');
  largo.addEventListener('input', () => { $('largo-valor').textContent = largo.value; });

  function generar() {
    try {
      $('generada').value = generarContrasena({
        largo: parseInt(largo.value, 10),
        minus: $('op-minus').checked,
        mayus: $('op-mayus').checked,
        num: $('op-num').checked,
        sim: $('op-sim').checked,
        evitarAmbiguos: $('op-ambiguos').checked
      }, window.crypto);
      $('copiado').textContent = '';
    } catch (err) {
      $('copiado').textContent = err.message;
    }
  }
  $('btn-generar').addEventListener('click', generar);

  $('btn-copiar').addEventListener('click', async () => {
    const valor = $('generada').value;
    if (!valor) return;
    try {
      await navigator.clipboard.writeText(valor);
      $('copiado').textContent = 'Copiada al portapapeles.';
    } catch {
      $('generada').select();
      $('copiado').textContent = 'Selecciónala y cópiala con Ctrl+C.';
    }
  });

  generar();
}

if (typeof document !== 'undefined') {
  document.addEventListener('DOMContentLoaded', iniciarInterfaz);
}

// Permite probar la lógica con Node (npm test)
if (typeof module !== 'undefined' && module.exports) {
  module.exports = { analizarContrasena, formatearTiempo, generarContrasena, enteroSeguro, sha1Hex, vecesFiltrada };
}
