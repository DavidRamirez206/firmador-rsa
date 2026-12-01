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
python main.py
```

## Reparto del trabajo

| Parte | Archivos | Responsable | Estado |
|---|---|---|---|
| Menú y generación de claves | `main.py`, `claves.py` | Ismael Barrionuevo (`DavidRamirez206`) | Hecho |
| Firmar archivo | `firmar.py` | Catalina Bernal (`CatalinaBernalB`) | Pendiente |
| Verificar firma | `verificar.py` | Luis López (`Rashomon999`) | Pendiente |

Cada archivo pendiente explica en su encabezado las entradas, los pasos y las funciones a usar.

### Cómo trabajar

Cada persona modifica solo su archivo, en una rama propia:

```bash
git checkout -b firmar           # o: verificar
# ...programar y probar...
git add firmar.py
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

## Para la sustentación

- **Firma digital:** se calcula el hash SHA-256 del archivo y se firma con la clave privada. Cualquiera
  con la clave pública puede comprobarlo. Garantiza integridad y autenticidad, **no** confidencialidad:
  el archivo no se cifra.
- **RSA de 3072 bits:** unos 128 bits de seguridad, según NIST SP 800-57.
- **PSS en lugar de PKCS#1 v1.5:** es el esquema de relleno recomendado para firmas nuevas (RFC 8017);
  incluye un salt aleatorio, así que firmar dos veces el mismo archivo produce firmas distintas.
- **Protección de la clave privada:** de la contraseña se deriva una llave (PBKDF2) con la que se cifra
  la clave (AES-256-CBC). Sin la contraseña correcta no se puede cargar.
- **Límite:** la verificación demuestra que firmó quien tiene la clave privada correspondiente a esa
  clave pública; que la clave pública sea de quien dice ser hay que confirmarlo por otro medio.
