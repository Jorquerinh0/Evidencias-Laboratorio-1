import sys
# Usamos 'rdpcap' para leer archivos de captura, y los demás para identificar los paquetes
from scapy.all import rdpcap, ICMP, Raw

def descifrado_cesar(texto_cifrado, desplazamiento):
    """
    Descifra un texto cifrado con el algoritmo César. Es la operación inversa
    a la función de cifrado de la Actividad 1.
    """
    texto_plano = ""
    for char in texto_cifrado:
        if 'a' <= char <= 'z':
            offset = ord('a')
            char_code = ord(char) - offset
            # La única diferencia es que restamos el desplazamiento en lugar de sumarlo
            nuevo_code = (char_code - desplazamiento) % 26
            texto_plano += chr(nuevo_code + offset)
        else:
            # Mantenemos espacios y otros símbolos sin cambios
            texto_plano += char
    return texto_plano

def es_espanol_probable(texto):
    """
    Esta es una función simple para 'adivinar' cuál es el mensaje correcto.
    Busca palabras cortas y comunes en español para puntuar el texto.
    """
    texto = texto.lower()
    palabras_comunes = [" y ", " en ", " de ", " la ", " el ", " que ", " con ", "redes", "seguridad"]
    score = 0
    for palabra in palabras_comunes:
        if palabra in texto:
            score += 1
    # Si encontramos al menos 2 palabras comunes, es muy probable que sea el mensaje
    return score >= 2

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Uso: python3 readv2.py <archivo.pcapng>")
        sys.exit(1)

    archivo_pcap = sys.argv[1]

    # 1. Leemos el archivo de captura de red
    print(f"Leyendo paquetes desde '{archivo_pcap}'...")
    paquetes = rdpcap(archivo_pcap)

    mensaje_cifrado_reconstruido = ""

    # 2. Iteramos sobre cada paquete capturado para extraer el mensaje
    for paquete in paquetes:
        # Buscamos solo paquetes que sean ICMP Echo Request y que contengan datos (Raw)
        if paquete.haslayer(ICMP) and paquete[ICMP].type == 8 and paquete.haslayer(Raw):
            try:
                # Extraemos el caracter del campo 'load' y lo añadimos al mensaje
                caracter = paquete[Raw].load.decode('utf-8')
                mensaje_cifrado_reconstruido += caracter
            except:
                continue # Ignoramos paquetes que no podamos decodificar

    print(f"Mensaje cifrado reconstruido: {mensaje_cifrado_reconstruido}\n")
    print("--- Iniciando descifrado por fuerza bruta ---")

    # 3. Aplicamos fuerza bruta: probamos a descifrar con todas las claves (de 1 a 25)
    for i in range(1, 26):
        mensaje_descifrado = descifrado_cesar(mensaje_cifrado_reconstruido, i)

        # 4. Usamos nuestra función heurística para resaltar el resultado más probable
        if es_espanol_probable(mensaje_descifrado):
            color_verde = '\033[92m' # Código de color para la terminal
            color_fin = '\033[0m'
            print(f"Intento {i:02d}: {color_verde}{mensaje_descifrado} <--- Opción más probable{color_fin}")
        else:
            print(f"Intento {i:02d}: {mensaje_descifrado}")
