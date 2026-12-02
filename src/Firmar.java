import java.io.Console;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.nio.file.StandardOpenOption;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.util.Arrays;
import java.util.Base64;

import javax.crypto.Cipher;
import javax.crypto.EncryptedPrivateKeyInfo;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Opción 2: firma de un archivo.
 *
 * Responsable: Catalina Bernal (CatalinaBernalB).
 *
 * Entradas:
 *     * Ruta de un archivo cualquiera.
 *     * Ruta del archivo de la clave privada (PEM cifrado, ver Claves.java).
 *     * Contraseña de la clave privada.
 *
 * Salida:
 *     * Archivo '<archivo>.sig' con la firma en bytes, sin codificar.
 *
 * Pasos:
 *     1. Mostrar el nombre, el tamaño y el hash SHA-256 del archivo, para que
 *        el usuario confirme qué va a firmar antes de dar la contraseña.
 *     2. Descifrar la clave privada con la contraseña. Si es incorrecta se
 *        informa y no se firma.
 *     3. Firmar con RSA-PSS: SHA-256, MGF1 con SHA-256 y salt de 32 bytes
 *        (los mismos parámetros que usa Verificar.java).
 *     4. Guardar la firma en el archivo .sig sin sobrescribir uno existente.
 *
 * Los errores los muestra el menú de Main.java.
 */
class Firmar {

    /**
     * Descifra la clave privada guardada por Claves.java.
     *
     * El PEM contiene una estructura EncryptedPrivateKeyInfo (PKCS#8 cifrado).
     * Sus parámetros (salt, iteraciones e IV) dicen cómo derivar la llave a
     * partir de la contraseña y cómo descifrar la clave.
     *
     * @throws IllegalArgumentException si la contraseña es incorrecta o el
     *         archivo no es una clave privada cifrada válida
     */
    static PrivateKey leerClavePrivada(String pem, char[] contrasena) throws Exception {
        String base64 = pem
                .replace("-----BEGIN ENCRYPTED PRIVATE KEY-----", "")
                .replace("-----END ENCRYPTED PRIVATE KEY-----", "")
                .replaceAll("\\s", "");

        PBEKeySpec especificacion = new PBEKeySpec(contrasena);
        try {
            EncryptedPrivateKeyInfo info =
                    new EncryptedPrivateKeyInfo(Base64.getDecoder().decode(base64));

            // Para PBES2 el nombre del algoritmo sale de sus parámetros, por
            // ejemplo "PBEWithHmacSHA256AndAES_256" (el que usa Claves.java).
            AlgorithmParameters parametros = info.getAlgParameters();
            String algoritmo = parametros.toString();

            SecretKey llave = SecretKeyFactory.getInstance(algoritmo).generateSecret(especificacion);
            Cipher descifrador = Cipher.getInstance(algoritmo);
            descifrador.init(Cipher.DECRYPT_MODE, llave, parametros);

            // Con una contraseña incorrecta el descifrado da basura, y aquí
            // falla al no poder interpretarla como una clave PKCS#8.
            PKCS8EncodedKeySpec pkcs8 = info.getKeySpec(descifrador);
            return KeyFactory.getInstance("RSA").generatePrivate(pkcs8);
        } catch (GeneralSecurityException | IllegalArgumentException | java.io.IOException e) {
            throw new IllegalArgumentException(
                    "No se pudo abrir la clave privada: contraseña incorrecta o archivo no válido.");
        } finally {
            especificacion.clearPassword();
        }
    }

    /**
     * Firma los datos con RSA-PSS y devuelve la firma en bytes.
     *
     * El salt es aleatorio, así que dos firmas del mismo archivo salen
     * distintas y ambas son válidas.
     */
    static byte[] firmarDatos(byte[] datos, PrivateKey clave) throws Exception {
        // Mismos parámetros que al verificar (ver "Acuerdos comunes" del README).
        Signature firmador = Signature.getInstance("RSASSA-PSS");
        firmador.setParameter(new PSSParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        firmador.initSign(clave);
        firmador.update(datos);
        return firmador.sign();
    }

    /** Hash SHA-256 en hexadecimal, para mostrarle al usuario qué va a firmar. */
    static String sha256Hex(byte[] datos) throws Exception {
        StringBuilder hex = new StringBuilder();
        for (byte b : MessageDigest.getInstance("SHA-256").digest(datos)) {
            hex.append(String.format("%02x", b));
        }
        return hex.toString();
    }

    /**
     * Lee la contraseña sin mostrarla cuando hay consola. Si la entrada está
     * redirigida (sin consola) se lee como texto normal.
     */
    private static char[] leerContrasena(String mensaje) {
        Console consola = System.console();
        if (consola != null) {
            char[] contrasena = consola.readPassword("%s", mensaje);
            if (contrasena == null) {
                throw new IllegalArgumentException("No se recibió la contraseña.");
            }
            return contrasena;
        }
        System.out.print(mensaje);
        return Main.ENTRADA.nextLine().toCharArray();
    }

    /** Interacción con el usuario para la opción 2 del menú. */
    static void opcionFirmar() throws Exception {
        System.out.print("Archivo a firmar: ");
        Path rutaArchivo = Paths.get(Main.ENTRADA.nextLine().trim());
        if (!Files.isRegularFile(rutaArchivo)) {
            throw new IllegalArgumentException("El archivo '" + rutaArchivo + "' no existe.");
        }

        System.out.print("Archivo de la clave privada [privada.pem]: ");
        String textoPrivada = Main.ENTRADA.nextLine().trim();
        Path rutaPrivada = Paths.get(textoPrivada.isEmpty() ? "privada.pem" : textoPrivada);

        System.out.print("Archivo para la firma [" + rutaArchivo + ".sig]: ");
        String textoFirma = Main.ENTRADA.nextLine().trim();
        Path rutaFirma = Paths.get(textoFirma.isEmpty() ? rutaArchivo + ".sig" : textoFirma);

        // Se valida antes de pedir la contraseña para no firmar en vano.
        if (Files.exists(rutaFirma)) {
            throw new IllegalArgumentException("El archivo '" + rutaFirma + "' ya existe.");
        }

        byte[] datos = Files.readAllBytes(rutaArchivo);
        String pemPrivada = new String(Files.readAllBytes(rutaPrivada));

        // Se muestra qué se va a firmar antes de pedir la contraseña.
        System.out.println("Archivo: " + rutaArchivo.getFileName() + " (" + datos.length + " bytes)");
        System.out.println("SHA-256: " + sha256Hex(datos));

        char[] contrasena = leerContrasena("Contraseña de la clave privada: ");
        PrivateKey clave;
        try {
            clave = leerClavePrivada(pemPrivada, contrasena);
        } finally {
            Arrays.fill(contrasena, ' ');
        }

        byte[] firma = firmarDatos(datos, clave);

        // CREATE_NEW falla si el archivo ya existe, así no se pisa una firma.
        Files.write(rutaFirma, firma, StandardOpenOption.CREATE_NEW);
        System.out.println("Firma guardada en: " + rutaFirma);
    }
}
