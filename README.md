# Firmador y verificador de firmas RSA

Programa de consola hecho con la API criptográfica de Java. Tiene tres opciones:

1. **Generar un par de claves RSA** en dos archivos separados, con la clave privada protegida por contraseña.
2. **Firmar un archivo** con la clave privada y guardar la firma en un archivo aparte.
3. **Verificar una firma** con el archivo original, la firma y la clave pública.

## Integrantes

| Integrante | Usuario de GitHub | Parte | Archivos |
|---|---|---|---|
| Ismael Barrionuevo | `DavidRamirez206` | Menú y generación de claves | `src/Main.java`, `src/Claves.java` |
| Catalina Bernal | `CatalinaBernalB` | Firma de archivos | `src/Firmar.java` |
| Luis López | `Rashomon999` | Verificación de firmas | `src/Verificar.java` |

## Compilar y ejecutar

Requiere Java 11 o superior (`java -version`). Desde la raíz del repositorio:

```bash
javac -encoding UTF-8 -d out src/*.java
java -cp out Main
```

## Cómo probar

### Prueba automática

Genera claves, firma y verifica sin usar el menú, y revisa los casos de error:

```bash
javac -encoding UTF-8 -d out -sourcepath src test/PruebaFirmas.java
java -cp out PruebaFirmas
```

### Prueba manual

En Windows conviene ejecutar `chcp 65001` antes, para que las tildes se vean bien en la consola.

1. Crear un archivo de prueba, por ejemplo `documento.txt`.
2. Opción 1: generar `privada.pem` y `publica.pem` con una contraseña de al menos 12 caracteres.
3. Opción 2: firmar `documento.txt`. Se crea `documento.txt.sig`.
4. Opción 3: verificar `documento.txt` con su firma y `publica.pem`. Debe salir "Firma VÁLIDA".

Casos de error que se pueden revisar:

| Caso | Resultado esperado |
|---|---|
| Firmar con una contraseña incorrecta | Error y no se crea la firma |
| Modificar `documento.txt` después de firmarlo y verificar | Firma NO VÁLIDA |
| Verificar con la clave pública de otro par | Firma NO VÁLIDA |
| Firmar cuando el `.sig` ya existe | Error: el archivo ya existe |

### Compatibilidad con OpenSSL

Las claves y las firmas usan formatos estándar, así que también se pueden revisar con OpenSSL. Por
ejemplo, este comando verifica una firma hecha por el programa:

```bash
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:digest \
    -verify publica.pem -signature documento.txt.sig documento.txt
```

## Estructura

```
src/
  Main.java          Menú principal
  Claves.java        Opción 1: generación del par de claves
  Firmar.java        Opción 2: firma de un archivo
  Verificar.java     Opción 3: verificación de una firma
test/
  PruebaFirmas.java  Prueba automática de las tres opciones
```

- `Main.java` muestra el menú y llama a la opción elegida. Si una opción falla, muestra el error y
  vuelve al menú.
- `Claves.java` genera un par de claves RSA de 3072 bits, cifra la clave privada con la contraseña y
  guarda las dos claves en archivos separados.
- `Firmar.java` muestra el nombre, el tamaño y el hash SHA-256 del archivo, pide la contraseña,
  descifra la clave privada y firma el archivo. Si la contraseña es incorrecta no firma nada.
- `Verificar.java` carga la clave pública, el archivo y la firma, y dice si la firma es válida o no.
- `PruebaFirmas.java` prueba el flujo completo sin pasar por el menú.

## Informe

### Cómo hicimos el programa

Primero acordamos la estructura del programa y los formatos que las tres partes iban a compartir. Así
cada integrante pudo trabajar en su archivo, en una rama propia, sin depender de los demás. Después
integramos los cambios en el repositorio. Los formatos que acordamos fueron estos:

| Elemento | Formato | En Java |
|---|---|---|
| Clave privada | PEM, PKCS#8 cifrado con contraseña | `EncryptedPrivateKeyInfo` |
| Clave pública | PEM, SubjectPublicKeyInfo | `X509EncodedKeySpec` |
| Algoritmo de firma | RSA-PSS con SHA-256, MGF1-SHA256 y salt de 32 bytes | `Signature.getInstance("RSASSA-PSS")` + `PSSParameterSpec` |
| Archivo de firma | `<archivo>.sig`, bytes sin codificar | |

Para cada tarea usamos estas clases de la API de Java:

| Tarea | Clases |
|---|---|
| Generar las claves | `KeyPairGenerator`, `RSAKeyGenParameterSpec` |
| Cifrar y descifrar la clave privada | `SecretKeyFactory`, `PBEKeySpec`, `Cipher`, `EncryptedPrivateKeyInfo` |
| Leer las claves desde PEM | `Base64`, `PKCS8EncodedKeySpec`, `X509EncodedKeySpec`, `KeyFactory` |
| Firmar y verificar | `Signature` con `RSASSA-PSS` y `PSSParameterSpec` |
| Calcular el hash del archivo | `MessageDigest` |

### Detalles técnicos

| Aspecto | Implementación |
|---|---|
| Claves | RSA de 3072 bits (unos 128 bits de seguridad, NIST SP 800-57), exponente público 65537 |
| Protección de la clave privada | PKCS#8 cifrado con AES-256-CBC, con la llave derivada de la contraseña mediante PBKDF2-HMAC-SHA256, 600 000 iteraciones y salt de 16 bytes |
| Contraseña | Mínimo 12 caracteres |
| Firma | RSA-PSS (RFC 8017) sobre el hash SHA-256 del archivo |
| Salt de PSS | Aleatorio, por eso dos firmas del mismo archivo son distintas |

### Dificultades

- **Cambio de lenguaje.** Al principio empezamos el proyecto en Python, pero luego revisamos la
  consigna y vimos que pedía usar la API criptográfica de Java. Por eso migramos todo a Java. Como ya
  teníamos claros los formatos y la división del trabajo, la migración fue más rápida.
- **Guardar la clave privada cifrada.** Java no trae una forma directa de guardar una clave privada en
  PKCS#8 cifrado con PBES2, y la clase `EncryptedPrivateKeyInfo` no lo maneja igual en todas las
  versiones. Por eso tuvimos que armar a mano la estructura DER en `Claves.java`.
- **Parámetros de RSA-PSS.** Si no se configuran, Java usa SHA-1 por defecto para PSS. Tuvimos que
  fijar los parámetros explícitamente con `PSSParameterSpec`, y además usar exactamente los mismos al
  firmar y al verificar, porque si no coinciden la firma nunca es válida.
- **Detectar una contraseña incorrecta.** Al descifrar con una contraseña equivocada no siempre sale el
  mismo error. A veces falla el descifrado y a veces sale información sin sentido que luego no se puede
  leer como clave. Lo resolvimos atrapando esos errores y mostrando un solo mensaje claro.
- **Leer la contraseña sin mostrarla.** `System.console()` devuelve `null` cuando el programa se ejecuta
  desde un IDE o con la entrada redirigida. En ese caso la contraseña se lee como texto normal, para que
  el programa no se caiga.
- **Integrar el trabajo en Git.** En algunos momentos tuvimos conflictos al traer los cambios de los
  compañeros, porque había cambios locales sin guardar. Aprendimos a usar `git stash` y a trabajar cada
  uno en su propia rama.

### Conclusiones

- La firma digital garantiza la integridad y la autenticidad de un archivo. Si el archivo cambia aunque
  sea un carácter, la verificación falla, y solo quien tiene la clave privada puede producir una firma
  válida. En cambio, la firma no cifra el archivo, así que no da confidencialidad.
- La verificación demuestra que firmó quien tiene la clave privada que corresponde a la clave pública
  usada. La identidad del dueño de esa clave pública hay que confirmarla por otro medio.
- Proteger la clave privada con contraseña es igual de importante que la firma. Si alguien obtiene la
  clave privada sin protección, puede firmar en nombre de su dueño.
- RSA-PSS usa un salt aleatorio, por lo que dos firmas del mismo archivo son distintas y aun así las dos
  son válidas.
- Acordar los formatos desde el inicio fue clave para que tres personas trabajaran por separado y luego
  todo funcionara junto.
- La API criptográfica de Java es completa, pero hay que configurar muchos detalles a mano. Los valores
  por defecto no siempre son los más seguros.
