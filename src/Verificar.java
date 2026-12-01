import java.nio.file.Files;
import java.nio.file.Paths;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Opción 3: verificación de una firma.
 *
 * Responsable: Luis López (Rashomon999).
 *
 * Entradas:
 *     * Ruta del archivo original.
 *     * Ruta del archivo de la firma (bytes sin codificar, ver Firmar.java).
 *     * Ruta del archivo de la clave pública (PEM, ver Claves.java).
 *
 * Salida:
 *     * Mensaje en pantalla: firma VÁLIDA o NO VÁLIDA.
 *
 * Pasos:
 *     1. Leer la clave pública: quitar las líneas BEGIN/END del PEM, decodificar
 *        el Base64 y cargarla con X509EncodedKeySpec (SubjectPublicKeyInfo).
 *     2. Leer el archivo original y la firma en modo binario.
 *     3. Verificar con RSA-PSS usando los mismos parámetros que al firmar:
 *        SHA-256, MGF1 con SHA-256 y salt de 32 bytes.
 *     4. verify() devuelve true o false. Si la firma ni siquiera tiene el
 *        tamaño correcto lanza SignatureException: también es NO VÁLIDA.
 *
 * Los errores (archivo inexistente, PEM dañado) los muestra el menú de Main.java.
 */
class Verificar {

    /** Lee una clave pública RSA desde el texto de un archivo PEM. */
    static PublicKey leerClavePublica(String pem) throws Exception {
        String base64 = pem
                .replace("-----BEGIN PUBLIC KEY-----", "")
                .replace("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s", "");
        byte[] der = Base64.getDecoder().decode(base64);
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    /** Comprueba si la firma corresponde a los datos y a la clave pública. */
    static boolean verificarFirma(byte[] datos, byte[] firma, PublicKey clave) throws Exception {
        // Mismos parámetros que al firmar (ver "Acuerdos comunes" del README).
        Signature verificador = Signature.getInstance("RSASSA-PSS");
        verificador.setParameter(new PSSParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1));
        verificador.initVerify(clave);
        verificador.update(datos);
        try {
            return verificador.verify(firma);
        } catch (SignatureException e) {
            return false;
        }
    }

    /** Interacción con el usuario para la opción 3 del menú. */
    static void opcionVerificar() throws Exception {
        System.out.print("Archivo original: ");
        String rutaArchivo = Main.ENTRADA.nextLine().trim();

        System.out.print("Archivo de la firma [" + rutaArchivo + ".sig]: ");
        String rutaFirma = Main.ENTRADA.nextLine().trim();
        if (rutaFirma.isEmpty()) {
            rutaFirma = rutaArchivo + ".sig";
        }

        System.out.print("Archivo de la clave pública [publica.pem]: ");
        String rutaPublica = Main.ENTRADA.nextLine().trim();
        if (rutaPublica.isEmpty()) {
            rutaPublica = "publica.pem";
        }

        byte[] datos = Files.readAllBytes(Paths.get(rutaArchivo));
        byte[] firma = Files.readAllBytes(Paths.get(rutaFirma));
        PublicKey clave = leerClavePublica(new String(Files.readAllBytes(Paths.get(rutaPublica))));

        if (verificarFirma(datos, firma, clave)) {
            System.out.println("Firma VÁLIDA.");
        } else {
            System.out.println("Firma NO VÁLIDA.");
        }
    }
}
