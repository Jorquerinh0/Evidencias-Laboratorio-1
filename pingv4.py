import sys
from scapy.all import IP, ICMP, send
import time

def enviar_mensaje_icmp(destino_ip, mensaje):
    """
    Envía un mensaje, carácter por carácter, dentro del payload de paquetes ICMP.
    """
    if not mensaje:
        print("El mensaje está vacío, no se enviarán paquetes.")
        return

    print(f"Enviando mensaje '{mensaje}' a {destino_ip}...")

    # 1. Iteramos sobre cada caracter del mensaje cifrado
    for i, char in enumerate(mensaje):
        # 2. Creamos un paquete ICMP Echo Request (ping) para cada caracter
        #    La estructura es: Capa IP -> Capa ICMP -> Datos Crudos (nuestro caracter)
        paquete = IP(dst=destino_ip) / ICMP(type=8, code=0) / bytes(char, 'utf-8')

        # 3. Enviamos el paquete a la red. 
        #    'verbose=0' es para que Scapy no muestre sus propios mensajes.
        send(paquete, verbose=0)
        print(f"Enviado paquete {i+1}/{len(mensaje)} con el caracter: '{char}'")

        # 4. Agregamos una pequeña pausa para no saturar la red y ser más discretos
        time.sleep(0.2)

    print(f"\nSe han enviado {len(mensaje)} paquetes en total.")


if __name__ == "__main__":
    # Verificamos que se pasen los argumentos correctos
    if len(sys.argv) != 3:
        print("Uso: sudo python3 pingv4.py <IP_destino> \"<mensaje>\"")
        print("Ejemplo: sudo python3 pingv4.py 127.0.0.1 \"larycxpajorj h bnpdarmjm nw anmnb\"")
        sys.exit(1)

    destino = sys.argv[1]
    mensaje_cifrado = sys.argv[2]

    # Llamamos a la función para iniciar el envío
    enviar_mensaje_icmp(destino, mensaje_cifrado)
