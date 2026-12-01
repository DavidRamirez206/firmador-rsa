/**
 * Opción 2: firma de un archivo.
 *
 * PENDIENTE. Responsable: Catalina Bernal (CatalinaBernalB).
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
 *     1. Leer la clave privada: quitar las líneas BEGIN/END del PEM y decodificar
 *        el Base64. Con new EncryptedPrivateKeyInfo(der), sus getAlgParameters()
 *        y el nombre parametros.toString(), crear SecretKeyFactory y Cipher en
 *        modo DECRYPT_MODE; info.getKeySpec(cipher) da el PKCS8EncodedKeySpec y
 *        KeyFactory.getInstance("RSA").generatePrivate(...) la clave.
 *        Si la contraseña es incorrecta lanza una excepción: no se debe firmar.
 *     2. Leer el archivo en modo binario (Files.readAllBytes).
 *     3. Firmar con Signature.getInstance("RSASSA-PSS"), usando
 *        setParameter(new PSSParameterSpec("SHA-256", "MGF1",
 *                     MGF1ParameterSpec.SHA256, 32, 1)),
 *        initSign(clave), update(datos) y sign().
 *     4. Guardar la firma en el archivo .sig e informar al usuario.
 *
 * Los errores los muestra el menú de Main.java.
 */
class Firmar {

    /** Interacción con el usuario para la opción 2 del menú. */
    static void opcionFirmar() throws Exception {
        throw new UnsupportedOperationException();
    }
}
