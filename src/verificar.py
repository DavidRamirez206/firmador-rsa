"""Opción 3: verificación de una firma.

Responsable: Luis López (@Rashomon999).

Entradas:
    * Ruta del archivo original.
    * Ruta del archivo de la firma (bytes sin codificar, ver firmar.py).
    * Ruta del archivo de la clave pública (PEM, ver claves.py).

Salida:
    * Mensaje en pantalla: firma VÁLIDA o NO VÁLIDA.

Pasos:
    1. Leer la clave pública con serialization.load_pem_public_key(datos).
    2. Leer el archivo original y la firma en modo binario.
    3. Verificar con clave.verify(firma, datos, padding, hashes.SHA256()),
       usando los mismos parámetros que al firmar:
       padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                   salt_length=padding.PSS.DIGEST_LENGTH).
    4. verify() no devuelve nada si la firma es correcta; si no lo es, lanza
       cryptography.exceptions.InvalidSignature (hay que capturarla).

Los errores OSError y ValueError ya los muestra el menú de main.py.
"""

from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


def verificar_firma(datos, firma, pem_publica):
    """Comprueba si la firma corresponde a los datos y a la clave pública.

    Args:
        datos: contenido del archivo original, en bytes.
        firma: contenido del archivo .sig, en bytes.
        pem_publica: clave pública en formato PEM, en bytes.

    Returns:
        True si la firma es válida, False si no lo es.

    Raises:
        ValueError: si la clave pública no es un PEM válido.
    """
    clave_publica = serialization.load_pem_public_key(pem_publica)

    # Mismos parámetros que al firmar (ver "Acuerdos comunes" del README).
    relleno = padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.DIGEST_LENGTH,
    )

    try:
        clave_publica.verify(firma, datos, relleno, hashes.SHA256())
    except InvalidSignature:
        return False
    return True


def opcion_verificar():
    """Interacción con el usuario para la opción 3 del menú."""
    ruta_archivo = Path(input("Archivo original: ").strip())
    ruta_firma = Path(
        input(f"Archivo de la firma [{ruta_archivo}.sig]: ").strip()
        or f"{ruta_archivo}.sig"
    )
    ruta_publica = Path(
        input("Archivo de la clave pública [publica.pem]: ").strip()
        or "publica.pem"
    )

    datos = ruta_archivo.read_bytes()
    firma = ruta_firma.read_bytes()
    pem_publica = ruta_publica.read_bytes()

    if verificar_firma(datos, firma, pem_publica):
        print("Firma VÁLIDA.")
    else:
        print("Firma NO VÁLIDA.")
