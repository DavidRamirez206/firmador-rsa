"""Opción 1: generación del par de claves RSA.

Produce dos archivos separados en formato PEM (texto):

* Clave privada: estructura PKCS#8, cifrada con la contraseña del usuario.
* Clave pública: estructura SubjectPublicKeyInfo, sin cifrar, porque está
  pensada para compartirse.
"""

from getpass import getpass
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Tamaño del módulo RSA en bits. 3072 bits equivalen a unos 128 bits de
# seguridad (NIST SP 800-57).
TAMANO_CLAVE = 3072

# Exponente público estándar (F4).
EXPONENTE_PUBLICO = 65537


def generar_par_claves(contrasena):
    """Genera un par de claves RSA y lo devuelve serializado en PEM.

    Args:
        contrasena: texto con el que se cifra la clave privada.

    Returns:
        Tupla (pem_privada, pem_publica), ambas como bytes.
    """
    clave_privada = rsa.generate_private_key(
        public_exponent=EXPONENTE_PUBLICO,
        key_size=TAMANO_CLAVE,
    )

    # BestAvailableEncryption deja que la librería elija el cifrado: deriva
    # una llave a partir de la contraseña (PBKDF2) y cifra con AES-256-CBC.
    # La contraseña no se guarda en ningún lado.
    pem_privada = clave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            contrasena.encode("utf-8")
        ),
    )

    # La clave pública se deriva de la privada.
    pem_publica = clave_privada.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    return pem_privada, pem_publica


def pedir_contrasena_nueva():
    """Pide la contraseña dos veces, sin mostrarla en pantalla.

    Raises:
        ValueError: si está vacía o las dos entradas no coinciden.
    """
    contrasena = getpass("Contraseña para la clave privada: ")
    if not contrasena:
        raise ValueError("La contraseña no puede estar vacía.")
    if getpass("Repita la contraseña: ") != contrasena:
        raise ValueError("Las contraseñas no coinciden.")
    return contrasena


def opcion_generar():
    """Interacción con el usuario para la opción 1 del menú."""
    ruta_privada = Path(
        input("Archivo para la clave privada [privada.pem]: ").strip()
        or "privada.pem"
    )
    ruta_publica = Path(
        input("Archivo para la clave pública [publica.pem]: ").strip()
        or "publica.pem"
    )

    # Se valida antes de generar: sobrescribir una clave privada la perdería
    # para siempre, y ambas claves deben quedar en archivos distintos.
    if ruta_privada.resolve() == ruta_publica.resolve():
        raise ValueError("Las dos claves deben ir en archivos distintos.")
    for ruta in (ruta_privada, ruta_publica):
        if ruta.exists():
            raise ValueError(f"El archivo '{ruta}' ya existe.")

    pem_privada, pem_publica = generar_par_claves(pedir_contrasena_nueva())

    ruta_privada.write_bytes(pem_privada)
    ruta_publica.write_bytes(pem_publica)

    print(f"Clave privada (protegida) guardada en: {ruta_privada}")
    print(f"Clave pública guardada en: {ruta_publica}")
