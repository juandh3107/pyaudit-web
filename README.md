# PyAudit — Auditor Técnico Web, SEO y Seguridad (Python + Vercel)

Aplicación web full-stack con **backend serverless en Python 3** (`/api/audit.py`) desplegable directamente en **Vercel** sin dependencias externas.

## Qué analiza el endpoint Python (`/api/audit`)
- **Validación SSRF:** bloquea direcciones locales/privadas antes de realizar peticiones salientes.
- **HTTP y Rendimiento:** código de estado, protocolo HTTPS, latencia en milisegundos, redirecciones y peso HTML.
- **Cabeceras de Seguridad:** verificación de `HSTS`, `CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy` y `Permissions-Policy`.
- **Auditoría SEO / HTML:** parser propio (`HTMLParser`) para `<title>`, meta descripción, canonical, `<h1>`, etiquetas OpenGraph, imágenes sin `alt` y conteo de enlaces.
- **Detección de Stack:** identifica señales de WordPress, PHP, Laravel, Vercel, Cloudflare, Nginx/Apache y Python.
- **Exportación e Historial:** descarga de reportes en **Markdown** o **JSON** e historial local.

## Prueba local
```bash
python3 dev_server.py
# Abre http://127.0.0.1:8770
```

## Despliegue en Vercel
Importa este repositorio en [vercel.com](https://vercel.com) (Vercel detecta automáticamente `api/audit.py` como función serverless Python y sirve el frontend estático).
