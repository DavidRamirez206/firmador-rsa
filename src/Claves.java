/**
 * Opción 1: generación del par de claves RSA.
 *
 * PENDIENTE. Responsable: Ismael Barrionuevo (DavidRamirez206).
 *
 * Entradas:
 *     * Ruta del archivo de la clave privada [privada.pem].
 *     * Ruta del archivo de la clave pública [publica.pem].
 *     * Contraseña de la clave privada, pedida dos veces (mínimo 12 caracteres;
 *       leerla con System.console().readPassword si hay consola).
 *
 * Salida:
 *     * Clave privada: PEM "ENCRYPTED PRIVATE KEY", PKCS#8 cifrado con la contraseña.
 *     * Clave pública: PEM "PUBLIC KEY", SubjectPublicKeyInfo (X.509).
 *
 * Pasos:
 *     1. Generar el par con KeyPairGenerator.getInstance("RSA"), inicializado
 *        con new RSAKeyGenParameterSpec(3072, RSAKeyGenParameterSpec.F4).
 *     2. Cifrar la privada (par.getPrivate().getEncoded() es el PKCS#8 sin cifrar):
 *        SecretKeyFactory y Cipher con "PBEWithHmacSHA256AndAES_256" y
 *        new PBEParameterSpec(salt de 16 bytes, 600000, new IvParameterSpec(iv de 16 bytes)).
 *        Ojo: new EncryptedPrivateKeyInfo(cipher.getParameters(), cifrado) no
 *        reconoce PBES2 en algunos JDK; si falla, hay que armar la estructura
 *        SEQUENCE { SEQUENCE { OID 1.2.840.113549.1.5.13, parámetros }, OCTET STRING }.
 *     3. La pública es par.getPublic().getEncoded() (ya es SubjectPublicKeyInfo).
 *     4. Guardar los dos archivos en PEM (Base64.getMimeEncoder entre las líneas
 *        BEGIN/END) sin sobrescribir archivos existentes.
 *
 * Los errores los muestra el menú de Main.java.
 */
class Claves {

    /** Interacción con el usuario para la opción 1 del menú. */
    static void opcionGenerar() throws Exception {
        throw new UnsupportedOperationException();
    }
}
