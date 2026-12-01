"""Opción 3: verificación de una firma.

PENDIENTE. Responsable: Luis López (@Rashomon999).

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


def opcion_verificar():
    """Interacción con el usuario para la opción 3 del menú."""
    raise NotImplementedError
