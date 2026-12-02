import java.nio.file.NoSuchFileException;
import java.util.Scanner;

/**
 * Firmador y verificador de firmas digitales RSA.
 *
 * Punto de entrada del programa. Muestra el menú y delega cada opción a su
 * clase; aquí no hay lógica criptográfica.
 *
 *     1) Claves.java     -> generación del par de claves
 *     2) Firmar.java     -> firma de un archivo
 *     3) Verificar.java  -> verificación de una firma
 */
public class Main {

    /** Entrada del teclado, compartida por todas las opciones. */
    static final Scanner ENTRADA = new Scanner(System.in);

    public static void main(String[] args) {
        while (true) {
            System.out.println();
            System.out.println("=== Firmador y verificador RSA ===");
            System.out.println("1) Generar par de claves");
            System.out.println("2) Firmar archivo");
            System.out.println("3) Verificar firma");
            System.out.println("0) Salir");
            System.out.print("Elija una opción: ");

            if (!ENTRADA.hasNextLine()) {
                break;
            }
            String eleccion = ENTRADA.nextLine().trim();
            if (eleccion.equals("0")) {
                break;
            }

            // Un error en una opción se informa y se vuelve al menú.
            try {
                switch (eleccion) {
                    case "1": Claves.opcionGenerar(); break;
                    case "2": Firmar.opcionFirmar(); break;
                    case "3": Verificar.opcionVerificar(); break;
                    default: System.out.println("Opción no válida.");
                }
            } catch (UnsupportedOperationException e) {
                System.out.println("Esta opción todavía está pendiente.");
            } catch (NoSuchFileException e) {
                System.out.println("Error: no existe el archivo '" + e.getFile() + "'.");
            } catch (Exception e) {
                // Se muestra solo el mensaje; si no hay, el nombre de la excepción.
                String mensaje = e.getMessage();
                System.out.println("Error: " + (mensaje != null ? mensaje : e.toString()));
            }
        }
    }
}
