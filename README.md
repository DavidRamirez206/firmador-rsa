# Firmador y verificador de firmas RSA

Programa de consola, con la API criptográfica de Java, que tiene tres opciones:

1. **Generar un par de claves RSA** en dos archivos; la clave privada queda protegida con contraseña.
2. **Firmar un archivo** con la clave privada y guardar la firma en un archivo aparte.
3. **Verificar una firma** con el archivo original, la firma y la clave pública.

## Compilar y ejecutar

Requiere Java 11 o superior (`java -version`). Desde la raíz del repositorio:

```bash
javac -encoding UTF-8 -d out src/*.java
java -cp out Main
```

## Estructura

```
src/
  Main.java        Menú principal
  Claves.java      Opción 1: generación del par de claves
  Firmar.java      Opción 2: firma de un archivo
  Verificar.java   Opción 3: verificación de una firma
```

## Reparto del trabajo

| Parte | Archivos | Responsable | Estado |
|---|---|---|---|
| Menú y generación de claves | `src/Main.java`, `src/Claves.java` | Ismael Barrionuevo (`DavidRamirez206`) | Menú base listo; claves pendiente |
| Firmar archivo | `src/Firmar.java` | Catalina Bernal (`CatalinaBernalB`) | Pendiente |
| Verificar firma | `src/Verificar.java` | Luis López (`Rashomon999`) | Hecho |

Cada archivo pendiente explica en su encabezado las entradas, los pasos y las clases de Java a usar.

### Cómo trabajar

Cada persona modifica solo su archivo, en una rama propia:

```bash
git checkout -b claves           # o: firmar
# ...programar y probar...
git add src/Claves.java
git commit -m "Implementa la generación de claves en Java"
git push -u origin claves        # y abrir un pull request hacia main
```

Al terminar, actualice la columna "Estado" de la tabla.

## Acuerdos comunes

Las tres partes deben respetar estos formatos para ser compatibles:

| Elemento | Formato | En Java |
|---|---|---|
| Clave privada | PEM, PKCS#8 cifrado con contraseña | `EncryptedPrivateKeyInfo` |
| Clave pública | PEM, SubjectPublicKeyInfo | `X509EncodedKeySpec` |
| Algoritmo de firma | RSA-PSS con SHA-256, MGF1-SHA256 y salt de 32 bytes | `Signature.getInstance("RSASSA-PSS")` + `PSSParameterSpec` |
| Archivo de firma | `<archivo>.sig`, bytes sin codificar | |

### Probar la verificación sin esperar a la opción 2

OpenSSL genera claves y firmas con el mismo formato:

```bash
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out privada.pem
openssl pkey -in privada.pem -pubout -out publica.pem
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
    -sign privada.pem -out documento.txt.sig documento.txt
```

## Detalles técnicos

| Aspecto | Implementación |
|---|---|
| Claves | RSA de 3072 bits (unos 128 bits de seguridad, NIST SP 800-57), exponente público 65537 |
| Protección de la clave privada | PKCS#8 cifrado con AES-256-CBC; llave derivada con PBKDF2-HMAC-SHA256, 600 000 iteraciones y salt de 16 bytes |
| Contraseña | Mínimo 12 caracteres |
| Firma | RSA-PSS (RFC 8017) sobre el hash SHA-256 del archivo |
| Salt de PSS | Aleatorio: dos firmas del mismo archivo son distintas |

La firma garantiza integridad y autenticidad, no confidencialidad: el archivo no se cifra. La
verificación demuestra que firmó quien tiene la clave privada correspondiente a la clave pública usada;
la identidad del dueño de esa clave pública debe confirmarse por otro medio.
