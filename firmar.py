"""Opción 2: firma de un archivo.

PENDIENTE. Responsable: Catalina Bernal (@CatalinaBernalB).

Entradas:
    * Ruta de un archivo cualquiera.
    * Ruta del archivo de la clave privada (PEM cifrado, ver claves.py).
    * Contraseña de la clave privada (pedirla con getpass).

Salida:
    * Archivo '<archivo>.sig' con la firma en bytes, sin codificar.

Pasos:
    1. Leer la clave privada y abrirla con
       serialization.load_pem_private_key(datos, password=...).
       Si la contraseña es incorrecta lanza ValueError: no se debe firmar.
    2. Leer el archivo en modo binario.
    3. Firmar con clave.sign(datos, padding, hashes.SHA256()), usando
       padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                   salt_length=padding.PSS.DIGEST_LENGTH).
    4. Guardar la firma en el archivo .sig e informar al usuario.

Los errores OSError y ValueError ya los muestra el menú de main.py.
"""


def opcion_firmar():
    """Interacción con el usuario para la opción 2 del menú."""
    raise NotImplementedError
