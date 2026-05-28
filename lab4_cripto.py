from Crypto.Cipher import DES, AES, DES3
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
import binascii

def ajustar_clave(key_input, tamano_requerido):
    key_bytes = key_input.encode('utf-8')
    if len(key_bytes) < tamano_requerido:
        bytes_faltantes = tamano_requerido - len(key_bytes)
        print(f"[*] Clave corta. Añadiendo {bytes_faltantes} bytes aleatorios...")
        key_bytes += get_random_bytes(bytes_faltantes)
    elif len(key_bytes) > tamano_requerido:
        print(f"[*] Clave larga. Truncando a {tamano_requerido} bytes...")
        key_bytes = key_bytes[:tamano_requerido]
    return key_bytes

def ajustar_iv(iv_input, tamano_requerido):
    iv_bytes = iv_input.encode('utf-8')
    if len(iv_bytes) < tamano_requerido:
        iv_bytes += get_random_bytes(tamano_requerido - len(iv_bytes))
    elif len(iv_bytes) > tamano_requerido:
        iv_bytes = iv_bytes[:tamano_requerido]
    return iv_bytes

def procesar_algoritmo(nombre, algoritmo, key, iv, texto_plano):
    print(f"\n--- Resultados para {nombre} ---")
    print(f"Clave Final (Hex) : {binascii.hexlify(key).decode('utf-8')}")
    print(f"IV Final (Hex)    : {binascii.hexlify(iv).decode('utf-8')}")

    # Cifrado
    cifrador = algoritmo.new(key, algoritmo.MODE_CBC, iv)
    # Se requiere padding porque CBC trabaja con bloques fijos
    texto_con_padding = pad(texto_plano.encode('utf-8'), algoritmo.block_size)
    texto_cifrado = cifrador.encrypt(texto_con_padding)
    print(f"Texto Cifrado (Hex): {binascii.hexlify(texto_cifrado).decode('utf-8')}")

    # Descifrado
    descifrador = algoritmo.new(key, algoritmo.MODE_CBC, iv)
    texto_descifrado_padding = descifrador.decrypt(texto_cifrado)
    texto_descifrado = unpad(texto_descifrado_padding, algoritmo.block_size).decode('utf-8')
    print(f"Texto Descifrado   : {texto_descifrado}")

def main():
    print("=== Laboratorio 4: Cifrado Simétrico ===")
    texto = input("Ingrese el texto a cifrar: ")
    
    # --- DES ---
    # Key: 8 bytes, IV: 8 bytes
    print("\n[ Configuración DES ]")
    key_des = input("Ingrese Key (ideal 8 bytes): ")
    iv_des = input("Ingrese IV (ideal 8 bytes): ")
    key_des_adj = ajustar_clave(key_des, 8)
    iv_des_adj = ajustar_iv(iv_des, 8)
    procesar_algoritmo("DES", DES, key_des_adj, iv_des_adj, texto)

    # --- AES-256 ---
    # Key: 32 bytes, IV: 16 bytes
    print("\n[ Configuración AES-256 ]")
    key_aes = input("Ingrese Key (ideal 32 bytes): ")
    iv_aes = input("Ingrese IV (ideal 16 bytes): ")
    key_aes_adj = ajustar_clave(key_aes, 32)
    iv_aes_adj = ajustar_iv(iv_aes, 16)
    procesar_algoritmo("AES-256", AES, key_aes_adj, iv_aes_adj, texto)

    # --- 3DES ---
    # Key: 24 bytes (o 16), IV: 8 bytes
    print("\n[ Configuración 3DES ]")
    key_3des = input("Ingrese Key (ideal 24 bytes): ")
    iv_3des = input("Ingrese IV (ideal 8 bytes): ")
    key_3des_adj = ajustar_clave(key_3des, 24)
    iv_3des_adj = ajustar_iv(iv_des, 8)
    procesar_algoritmo("3DES", DES3, key_3des_adj, iv_3des_adj, texto)

if __name__ == "__main__":
    main()