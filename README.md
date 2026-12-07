# 🔐 ClaveSegura

Verificador y generador de contraseñas que funciona **100 % en el navegador**. Mide la fuerza de una contraseña, revisa si apareció en filtraciones de datos y genera claves seguras, sin enviar nunca la contraseña a un servidor.

**Demo en vivo:** `https://EduardoBalbin.github.io/clave-segura/` *(se activa con GitHub Pages)*

## Funcionalidades

- **Medidor de fuerza:** calcula la entropía (en bits), detecta secuencias (`abc`, `123`, `qwerty`), repeticiones y contraseñas comunes, y estima el tiempo que tardaría un ataque en romperla.
- **Revisión de filtraciones:** consulta la API de [Have I Been Pwned](https://haveibeenpwned.com/API/v3#PwnedPasswords) usando **k-anonimato**: solo se envían los 5 primeros caracteres del hash SHA-1.
- **Generador criptográfico:** usa `crypto.getRandomValues()` con muestreo por rechazo (sin sesgo) y garantiza al menos un carácter de cada tipo elegido.
- **Accesible:** etiquetas ARIA, foco visible y mensajes con `aria-live`.

## Seguridad aplicada

| Práctica | Dónde está |
| --- | --- |
| La contraseña nunca sale del navegador | `app.js` → `vecesFiltrada()` envía solo el prefijo del hash |
| Aleatoriedad criptográfica, no `Math.random()` | `app.js` → `enteroSeguro()` |
| Content Security Policy (bloquea scripts externos) | `index.html` → etiqueta `<meta http-equiv="Content-Security-Policy">` |
| Sin `innerHTML` para evitar XSS | `app.js` usa `textContent` y `createElement` |
| Sin datos de referencia a terceros | `<meta name="referrer" content="no-referrer">` |

## Cómo funciona el k-anonimato

1. Se calcula el hash SHA-1 de la contraseña en el navegador: `password` → `5BAA61E4C9…`
2. Se envían solo los 5 primeros caracteres (`5BAA6`) a la API.
3. La API devuelve cientos de hashes que empiezan igual.
4. El navegador compara el resto del hash localmente. El servidor nunca sabe cuál era la contraseña.

## Tecnologías

HTML5, CSS3, JavaScript (ES2020), Web Crypto API, Fetch API. Sin librerías ni frameworks.

## Ejecutar en tu computadora

```bash
git clone https://github.com/EduardoBalbin/clave-segura.git
cd clave-segura
# La Web Crypto API necesita HTTPS o localhost. Levanta un servidor local:
npx serve .        # o: python -m http.server 8000
```

Abre `http://localhost:3000` (o `http://localhost:8000`).

## Pruebas

Requiere Node.js 18 o superior. No hay dependencias que instalar.

```bash
npm test
```

## Ideas para mejorar

- Usar una lista de contraseñas comunes más grande (por ejemplo, el top 10 000).
- Agregar un generador de frases de contraseña (*passphrases*).
- Convertirla en una PWA que funcione sin internet.

## Licencia

MIT
