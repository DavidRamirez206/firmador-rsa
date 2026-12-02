import java.io.Console;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.PBEParameterSpec;

/**
 * Opción 1: generación del par de claves RSA.
 *
 * Responsable: Ismael Barrionuevo (DavidRamirez206).
 *
 * Produce dos archivos separados en formato PEM (texto):
 *
 *     * Clave privada: PKCS#8 cifrada con la contraseña del usuario
 *       (PEM "ENCRYPTED PRIVATE KEY").
 *     * Clave pública: SubjectPublicKeyInfo, sin cifrar, porque está pensada
 *       para compartirse (PEM "PUBLIC KEY").
 *
 * Protección de la clave privada: la llave se deriva de la contraseña con
 * PBKDF2-HMAC-SHA256 (600 000 iteraciones, salt de 16 bytes) y la clave se
 * cifra con AES-256-CBC. La contraseña no se guarda en ningún lado.
 *
 * Los errores los muestra el menú de Main.java.
 */
class Claves {

    /**
     * Tamaño del módulo RSA en bits. 3072 bits equivalen a unos 128 bits de
     * seguridad (NIST SP 800-57).
     */
    static final int TAMANO_CLAVE = 3072;

    /** Algoritmo de cifrado de la clave privada: PBKDF2-HMAC-SHA256 + AES-256-CBC (PBES2). */
    static final String PROTECCION = "PBEWithHmacSHA256AndAES_256";

    /**
     * Iteraciones de PBKDF2. Cada iteración encarece los intentos de adivinar
     * la contraseña (OWASP recomienda 600 000 para HMAC-SHA256).
     */
    static final int ITERACIONES = 600_000;

    /** Tamaño en bytes del salt de PBKDF2 y del vector de inicialización (IV) de AES. */
    static final int TAMANO_SALT = 16;
    static final int TAMANO_IV = 16;

    /** Longitud mínima aceptada para la contraseña. */
    static final int LONGITUD_MINIMA = 12;

    /** OID de PBES2 (1.2.840.113549.1.5.13) codificado en DER. */
    private static final byte[] OID_PBES2 = {
        0x06, 0x09, 0x2A, (byte) 0x86, 0x48, (byte) 0x86, (byte) 0xF7, 0x0D, 0x01, 0x05, 0x0D
    };

    /** Fuente de números aleatorios criptográficamente segura. */
    private static final SecureRandom ALEATORIO = new SecureRandom();

    /**
     * Genera un par de claves RSA con exponente público 65537 (F4).
     */
    static KeyPair generarParClaves() throws Exception {
        KeyPairGenerator generador = KeyPairGenerator.getInstance("RSA");
        generador.initialize(new RSAKeyGenParameterSpec(TAMANO_CLAVE, RSAKeyGenParameterSpec.F4));
        return generador.generateKeyPair();
    }

    /**
     * Cifra la clave privada con la contraseña.
     *
     * @param pkcs8      clave privada sin cifrar (PrivateKey.getEncoded() es PKCS#8)
     * @param contrasena contraseña con la que se cifra
     * @return estructura EncryptedPrivateKeyInfo en DER
     */
    static byte[] cifrarClavePrivada(byte[] pkcs8, char[] contrasena) throws Exception {
        byte[] salt = new byte[TAMANO_SALT];
        byte[] iv = new byte[TAMANO_IV];
        ALEATORIO.nextBytes(salt);
        ALEATORIO.nextBytes(iv);

        PBEKeySpec especificacion = new PBEKeySpec(contrasena);
        try {
            SecretKey llave = SecretKeyFactory.getInstance(PROTECCION).generateSecret(especificacion);
            Cipher cifrador = Cipher.getInstance(PROTECCION);
            cifrador.init(Cipher.ENCRYPT_MODE, llave,
                    new PBEParameterSpec(salt, ITERACIONES, new IvParameterSpec(iv)));
            byte[] cifrado = cifrador.doFinal(pkcs8);

            // Estructura estándar EncryptedPrivateKeyInfo (RFC 5958):
            //   SEQUENCE {
            //     SEQUENCE { OID PBES2, parámetros (salt, iteraciones, IV) },
            //     OCTET STRING (clave cifrada)
            //   }
            // Se arma a mano porque la clase EncryptedPrivateKeyInfo del JDK
            // no reconoce PBES2 en todas las versiones.
            byte[] parametros = cifrador.getParameters().getEncoded();
            byte[] algoritmo = der(0x30, OID_PBES2, parametros);
            return der(0x30, algoritmo, der(0x04, cifrado));
        } finally {
            especificacion.clearPassword();
        }
    }

    /**
     * Codifica un elemento DER: etiqueta, longitud y contenido (las partes
     * se concatenan). Basta con longitudes de hasta 65 535 bytes.
     */
    static byte[] der(int etiqueta, byte[]... partes) {
        ByteArrayOutputStream contenido = new ByteArrayOutputStream();
        for (byte[] parte : partes) {
            contenido.write(parte, 0, parte.length);
        }
        int largo = contenido.size();

        ByteArrayOutputStream salida = new ByteArrayOutputStream();
        salida.write(etiqueta);
        if (largo < 0x80) {
            salida.write(largo);
        } else if (largo < 0x100) {
            salida.write(0x81);
            salida.write(largo);
        } else {
            salida.write(0x82);
            salida.write(largo >> 8);
            salida.write(largo & 0xFF);
        }
        salida.write(contenido.toByteArray(), 0, largo);
        return salida.toByteArray();
    }

    /**
     * Convierte datos DER a PEM: Base64 en líneas de 64 caracteres entre las
     * líneas BEGIN y END.
     */
    static String aPem(String etiqueta, byte[] der) {
        String cuerpo = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
        return "-----BEGIN " + etiqueta + "-----\n" + cuerpo + "\n-----END " + etiqueta + "-----\n";
    }

    /**
     * Pide la contraseña dos veces, sin mostrarla en pantalla cuando hay consola.
     *
     * @throws IllegalArgumentException si es muy corta o las dos entradas no coinciden
     */
    static char[] pedirContrasenaNueva() {
        char[] contrasena = leerSecreto("Contraseña para la clave privada (mínimo " + LONGITUD_MINIMA + "): ");
        if (contrasena.length < LONGITUD_MINIMA) {
            Arrays.fill(contrasena, ' ');
            throw new IllegalArgumentException(
                    "La contraseña debe tener al menos " + LONGITUD_MINIMA + " caracteres.");
        }
        char[] repetida = leerSecreto("Repita la contraseña: ");
        boolean iguales = Arrays.equals(contrasena, repetida);
        Arrays.fill(repetida, ' ');
        if (!iguales) {
            Arrays.fill(contrasena, ' ');
            throw new IllegalArgumentException("Las contraseñas no coinciden.");
        }
        return contrasena;
    }

    /**
     * Lee una línea sin mostrarla en pantalla. Si el programa no corre en una
     * terminal (por ejemplo, con la entrada redirigida) no hay consola y se
     * lee como texto normal.
     */
    private static char[] leerSecreto(String mensaje) {
        Console consola = System.console();
        if (consola != null) {
            char[] secreto = consola.readPassword("%s", mensaje);
            if (secreto == null) {
                throw new IllegalArgumentException("No se recibió la contraseña.");
            }
            return secreto;
        }
        System.out.print(mensaje);
        return Main.ENTRADA.nextLine().toCharArray();
    }

    /**
     * Crea el archivo de la clave privada accesible solo para su dueño.
     *
     * Los permisos 600 se fijan al crear el archivo, así nunca queda expuesto.
     * Files.createFile falla si el archivo ya existe, así no se sobrescribe.
     * En sistemas sin permisos de estilo Unix (Windows) se crea sin ellos.
     */
    static void guardarClavePrivada(Path ruta, String pem) throws Exception {
        try {
            Files.createFile(ruta,
                    PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
            Files.createFile(ruta);
        }
        Files.write(ruta, pem.getBytes(StandardCharsets.US_ASCII));
    }

    /** Interacción con el usuario para la opción 1 del menú. */
    static void opcionGenerar() throws Exception {
        System.out.print("Archivo para la clave privada [privada.pem]: ");
        String textoPrivada = Main.ENTRADA.nextLine().trim();
        Path rutaPrivada = Paths.get(textoPrivada.isEmpty() ? "privada.pem" : textoPrivada);

        System.out.print("Archivo para la clave pública [publica.pem]: ");
        String textoPublica = Main.ENTRADA.nextLine().trim();
        Path rutaPublica = Paths.get(textoPublica.isEmpty() ? "publica.pem" : textoPublica);

        // Se valida antes de generar: sobrescribir una clave privada la perdería
        // para siempre, y ambas claves deben quedar en archivos distintos.
        if (rutaPrivada.toAbsolutePath().normalize().equals(rutaPublica.toAbsolutePath().normalize())) {
            throw new IllegalArgumentException("Las dos claves deben ir en archivos distintos.");
        }
        for (Path ruta : new Path[] {rutaPrivada, rutaPublica}) {
            if (Files.exists(ruta)) {
                throw new IllegalArgumentException("El archivo '" + ruta + "' ya existe.");
            }
        }

        char[] contrasena = pedirContrasenaNueva();
        String pemPrivada;
        String pemPublica;
        try {
            KeyPair par = generarParClaves();
            pemPrivada = aPem("ENCRYPTED PRIVATE KEY",
                    cifrarClavePrivada(par.getPrivate().getEncoded(), contrasena));
            // getEncoded() de la clave pública ya es SubjectPublicKeyInfo.
            pemPublica = aPem("PUBLIC KEY", par.getPublic().getEncoded());
        } finally {
            Arrays.fill(contrasena, ' ');
        }

        guardarClavePrivada(rutaPrivada, pemPrivada);
        Files.write(rutaPublica, pemPublica.getBytes(StandardCharsets.US_ASCII));

        System.out.println("Clave privada (protegida) guardada en: " + rutaPrivada);
        System.out.println("Clave pública guardada en: " + rutaPublica);
    }
}
