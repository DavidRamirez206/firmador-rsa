"""Firmador y verificador de firmas digitales RSA.

Punto de entrada del programa. Muestra el menú y delega cada opción a su
módulo; aquí no hay lógica criptográfica.

    1) claves.py     -> generación del par de claves
    2) firmar.py     -> firma de un archivo
    3) verificar.py  -> verificación de una firma
"""

import claves
import firmar
import verificar

MENU = """
=== Firmador y verificador RSA ===
1) Generar par de claves
2) Firmar archivo
3) Verificar firma
0) Salir"""

# Relaciona cada opción del menú con la función que la atiende.
OPCIONES = {
    "1": claves.opcion_generar,
    "2": firmar.opcion_firmar,
    "3": verificar.opcion_verificar,
}


def main():
    """Repite el menú hasta que el usuario elige salir."""
    while True:
        print(MENU)
        eleccion = input("Elija una opción: ").strip()

        if eleccion == "0":
            break
        if eleccion not in OPCIONES:
            print("Opción no válida.")
            continue

        # Un error en una opción se informa y se vuelve al menú.
        try:
            OPCIONES[eleccion]()
        except NotImplementedError:
            print("Esta opción todavía está pendiente.")
        except (OSError, ValueError) as error:
            print(f"Error: {error}")


if __name__ == "__main__":
    try:
        main()
    except (KeyboardInterrupt, EOFError):
        # Salida limpia con Ctrl+C o Ctrl+D.
        print()
