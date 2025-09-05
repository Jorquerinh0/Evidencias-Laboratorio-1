import sys
from scapy.all import rdpcap, ICMP, Raw
from langdetect import detect, LangDetectException # Importamos la función de detección

def descifrado_cesar(texto_cifrado, desplazamiento):
    """
    Descifra un texto cifrado con el algoritmo César.
    """
    texto_plano = ""
    for char in texto_cifrado:
        if 'a' <= char <= 'z':
            offset = ord('a')
            char_code = ord(char) - offset
            nuevo_code = (char_code - desplazamiento) % 26
            texto_plano += chr(nuevo_code + offset)
        else:
            texto_plano += char
    return texto_plano

def es_espanol_ia(texto):
    """
    Utiliza un modelo de IA (langdetect) para determinar si el texto está en español.
    """
    try:
        # La función detect() devuelve el código del idioma (ej: 'es', 'en')
        if detect(texto) == 'es':
            return True
    except LangDetectException:
        # Esto ocurre si el texto es muy corto o ambiguo para ser detectado
        return False
    return False

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: python3 read_ia.py <archivo.pcapng>")
        sys.exit(1)

    archivo_pcap = sys.argv[1]
    paquetes = rdpcap(archivo_pcap)
    mensaje_cifrado_reconstruido = ""

    for paquete in paquetes:
        if paquete.haslayer(ICMP) and paquete[ICMP].type == 8 and paquete.haslayer(Raw):
            try:
                caracter = paquete[Raw].load.decode('utf-8')
                mensaje_cifrado_reconstruido += caracter
            except:
                continue

    print(f"Mensaje cifrado reconstruido: {mensaje_cifrado_reconstruido}\n")
    print("--- Iniciando descifrado por fuerza bruta con IA ---")

    for i in range(1, 26):
        mensaje_descifrado = descifrado_cesar(mensaje_cifrado_reconstruido, i)

        # Usamos nuestra nueva función para resaltar el resultado más probable
        if es_espanol_ia(mensaje_descifrado):
            color_verde = '\033[92m'
            color_fin = '\033[0m'
            print(f"Intento {i:02d}: {color_verde}{mensaje_descifrado} <--- Opción más probable (Detectado 'es'){color_fin}")
        else:
            print(f"Intento {i:02d}: {mensaje_descifrado}")
