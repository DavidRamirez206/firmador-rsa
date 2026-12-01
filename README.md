# Firmador y verificador de firmas RSA

Programa de consola con tres opciones:

1. **Generar un par de claves RSA** en dos archivos; la clave privada queda protegida con contraseña.
2. **Firmar un archivo** con la clave privada y guardar la firma en un archivo aparte.
3. **Verificar una firma** con el archivo original, la firma y la clave pública.

## Instalación y uso

Requiere Python 3.9 o superior.

```bash
python3 -m venv .venv
source .venv/bin/activate        # En Windows: .venv\Scripts\activate
pip install -r requirements.txt
python src/main.py
```

## Estructura

```
src/
  main.py        Menú principal
  claves.py      Opción 1: generación del par de claves
  firmar.py      Opción 2: firma de un archivo
  verificar.py   Opción 3: verificación de una firma
requirements.txt Dependencias
```

## Reparto del trabajo

| Parte | Archivos | Responsable | Estado |
|---|---|---|---|
| Menú y generación de claves | `src/main.py`, `src/claves.py` | Ismael Barrionuevo (`DavidRamirez206`) | Hecho |
| Firmar archivo | `src/firmar.py` | Catalina Bernal (`CatalinaBernalB`) | Pendiente |
| Verificar firma | `src/verificar.py` | Luis López (`Rashomon999`) | Pendiente |

Cada archivo pendiente explica en su encabezado las entradas, los pasos y las funciones a usar.

### Cómo trabajar

Cada persona modifica solo su archivo, en una rama propia:

```bash
git checkout -b firmar           # o: verificar
# ...programar y probar...
git add src/firmar.py
git commit -m "Implementa la firma de archivos"
git push -u origin firmar        # y abrir un pull request hacia main
```

Al terminar, actualice la columna "Estado" de la tabla.

## Acuerdos comunes

Las tres partes deben respetar estos formatos para ser compatibles:

| Elemento | Formato |
|---|---|
| Clave privada | PEM, PKCS#8 cifrado con contraseña |
| Clave pública | PEM, SubjectPublicKeyInfo |
| Algoritmo de firma | RSA-PSS con SHA-256, MGF1-SHA256 y salt de 32 bytes (`PSS.DIGEST_LENGTH`) |
| Archivo de firma | `<archivo>.sig`, bytes sin codificar |

### Probar la verificación sin esperar a la opción 2

Con las claves de la opción 1, OpenSSL genera una firma con el mismo formato (pide la contraseña):

```bash
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
    -sign privada.pem -out documento.txt.sig documento.txt
```

## Detalles técnicos

| Aspecto | Implementación |
|---|---|
| Claves | RSA de 3072 bits (unos 128 bits de seguridad, NIST SP 800-57), exponente público 65537 |
| Protección de la clave privada | PKCS#8 cifrado con AES-256-CBC; llave derivada con PBKDF2-HMAC-SHA256, 600 000 iteraciones y salt de 16 bytes |
| Contraseña | Mínimo 12 caracteres |
| Permisos de la clave privada | `600` (solo el dueño; no aplica en Windows) |
| Firma | RSA-PSS (RFC 8017) sobre el hash SHA-256 del archivo |
| Salt de PSS | Aleatorio: dos firmas del mismo archivo son distintas |

La firma garantiza integridad y autenticidad, no confidencialidad: el archivo no se cifra. La
verificación demuestra que firmó quien tiene la clave privada correspondiente a la clave pública usada;
la identidad del dueño de esa clave pública debe confirmarse por otro medio.
