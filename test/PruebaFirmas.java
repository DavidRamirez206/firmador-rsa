import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.PrivateKey;
import java.security.PublicKey;

/**
 * Prueba automática del flujo completo: generar claves, firmar y verificar.
 *
 * Usa directamente las funciones de Claves, Firmar y Verificar, sin pasar por
 * el menú ni crear archivos. Cada caso imprime OK o FALLA y al final se
 * informa el total.
 *
 * Compilar y ejecutar desde la raíz del repositorio:
 *
 *     javac -encoding UTF-8 -d out -sourcepath src test/PruebaFirmas.java
 *     java -cp out PruebaFirmas
 */
public class PruebaFirmas {

    private static final char[] CONTRASENA = "contrasena-de-prueba".toCharArray();

    private static int fallas = 0;

    public static void main(String[] args) throws Exception {
        byte[] datos = "hola mundo".getBytes(StandardCharsets.UTF_8);

        // Par de claves en PEM, igual que lo guarda la opción 1.
        KeyPair par = Claves.generarParClaves();
        String pemPrivada = Claves.aPem("ENCRYPTED PRIVATE KEY",
                Claves.cifrarClavePrivada(par.getPrivate().getEncoded(), CONTRASENA.clone()));
        String pemPublica = Claves.aPem("PUBLIC KEY", par.getPublic().getEncoded());

        PrivateKey privada = Firmar.leerClavePrivada(pemPrivada, CONTRASENA.clone());
        PublicKey publica = Verificar.leerClavePublica(pemPublica);
        byte[] firma = Firmar.firmarDatos(datos, privada);

        comprobar("La firma de un archivo es válida",
                Verificar.verificarFirma(datos, firma, publica));

        byte[] alterados = "hola mundo!".getBytes(StandardCharsets.UTF_8);
        comprobar("Un archivo modificado no pasa la verificación",
                !Verificar.verificarFirma(alterados, firma, publica));

        byte[] firmaDanada = firma.clone();
        firmaDanada[0] ^= 1;
        comprobar("Una firma modificada no pasa la verificación",
                !Verificar.verificarFirma(datos, firmaDanada, publica));

        PublicKey otraPublica = Claves.generarParClaves().getPublic();
        comprobar("Otra clave pública no valida la firma",
                !Verificar.verificarFirma(datos, firma, otraPublica));

        boolean rechazada;
        try {
            Firmar.leerClavePrivada(pemPrivada, "contrasena-incorrecta".toCharArray());
            rechazada = false;
        } catch (IllegalArgumentException e) {
            rechazada = true;
        }
        comprobar("Con una contraseña incorrecta no se abre la clave privada", rechazada);

        comprobar("Dos firmas del mismo archivo son distintas (salt aleatorio)",
                !java.util.Arrays.equals(firma, Firmar.firmarDatos(datos, privada)));

        System.out.println(fallas == 0 ? "Todas las pruebas pasaron." : fallas + " prueba(s) fallaron.");
        if (fallas > 0) {
            System.exit(1);
        }
    }

    private static void comprobar(String descripcion, boolean resultado) {
        System.out.println((resultado ? "OK     " : "FALLA  ") + descripcion);
        if (!resultado) {
            fallas++;
        }
    }
}
