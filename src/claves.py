"""Opción 1: generación del par de claves RSA.

Produce dos archivos separados en formato PEM (texto):

* Clave privada: estructura PKCS#8, cifrada con la contraseña del usuario.
* Clave pública: estructura SubjectPublicKeyInfo, sin cifrar, porque está
  pensada para compartirse.
"""

import os
from getpass import getpass
from pathlib import Path

from Crypto.PublicKey import RSA
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

# Tamaño del módulo RSA en bits. 3072 bits equivalen a unos 128 bits de
# seguridad (NIST SP 800-57).
TAMANO_CLAVE = 3072

# Exponente público estándar (F4).
EXPONENTE_PUBLICO = 65537

# Cifrado de la clave privada: la llave se deriva de la contraseña con
# PBKDF2-HMAC-SHA256 y la clave se cifra con AES-256-CBC (PKCS#8, PBES2).
PROTECCION = "PBKDF2WithHMAC-SHA256AndAES256-CBC"

# Iteraciones y salt de PBKDF2. Cada iteración encarece los intentos de
# adivinar la contraseña (OWASP recomienda 600 000 para HMAC-SHA256).
ITERACIONES = 600_000
TAMANO_SALT = 16

# Longitud mínima aceptada para la contraseña.
LONGITUD_MINIMA = 12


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

    # La librería cryptography no permite elegir las iteraciones en este
    # formato, así que el cifrado se hace con pycryptodome: recibe la clave
    # sin cifrar (solo en memoria) y devuelve el PEM cifrado.
    der_sin_cifrar = clave_privada.private_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pem_privada = RSA.import_key(der_sin_cifrar).export_key(
        format="PEM",
        pkcs=8,
        passphrase=contrasena.encode("utf-8"),
        protection=PROTECCION,
        prot_params={"iteration_count": ITERACIONES, "salt_size": TAMANO_SALT},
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
        ValueError: si es muy corta o las dos entradas no coinciden.
    """
    contrasena = getpass(
        f"Contraseña para la clave privada (mínimo {LONGITUD_MINIMA}): "
    )
    if len(contrasena) < LONGITUD_MINIMA:
        raise ValueError(
            f"La contraseña debe tener al menos {LONGITUD_MINIMA} caracteres."
        )
    if getpass("Repita la contraseña: ") != contrasena:
        raise ValueError("Las contraseñas no coinciden.")
    return contrasena


def guardar_clave_privada(ruta, datos):
    """Crea el archivo de la clave privada accesible solo para su dueño.

    Los permisos 600 se fijan al crear el archivo, así nunca queda expuesto.
    O_EXCL impide sobrescribir uno existente. En Windows no se aplican los
    permisos de estilo Unix.
    """
    descriptor = os.open(ruta, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as archivo:
        archivo.write(datos)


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

    guardar_clave_privada(ruta_privada, pem_privada)
    ruta_publica.write_bytes(pem_publica)

    print(f"Clave privada (protegida) guardada en: {ruta_privada}")
    print(f"Clave pública guardada en: {ruta_publica}")
