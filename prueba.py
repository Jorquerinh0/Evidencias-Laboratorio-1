import sys

def cifrado_cesar(mensaje, desplazamiento):
    """
    Cifra un mensaje usando el método César.
    
    Args:
        mensaje (str): El texto a cifrar.
        desplazamiento (int): El número de posiciones a desplazar.
        
    Returns:
        str: El mensaje cifrado.
    """
    resultado = ""
    for caracter in mensaje:
        # Revisa si el caracter es una letra
        if caracter.isalpha():
            # Determina si es una letra minúscula o mayúscula
            es_mayuscula = caracter.isupper()
            
            # Obtiene el valor ASCII base (A=65, a=97)
            valor_base = ord('A') if es_mayuscula else ord('a')
            
            # Aplica el desplazamiento y maneja el "wrap-around" (vuelta al inicio del abecedario)
            valor_cifrado = (ord(caracter) - valor_base + desplazamiento) % 26 + valor_base
            
            # Convierte de nuevo a caracter y lo añade al resultado
            resultado += chr(valor_cifrado)
        else:
            # Si no es una letra, lo añade sin cambios
            resultado += caracter
            
    return resultado

def main():
    """
    Función principal para manejar la ejecución desde la línea de comandos.
    """
    # Verifica que se hayan pasado los argumentos correctos
    if len(sys.argv) != 3:
        print("Uso: python nombre_del_script.py \"mensaje a cifrar\" numero_de_desplazamiento")
        sys.exit(1)
        
    mensaje = sys.argv[1]
    
    try:
        desplazamiento = int(sys.argv[2])
        if desplazamiento < 0:
            print("Error: El número de desplazamiento debe ser un entero positivo.")
            sys.exit(1)
    except ValueError:
        print("Error: El segundo argumento debe ser un número entero.")
        sys.exit(1)
        
    mensaje_cifrado = cifrado_cesar(mensaje, desplazamiento)
    print(f"Mensaje original: {mensaje}")
    print(f"Mensaje cifrado: {mensaje_cifrado}")

# Permite ejecutar la función main cuando el script es llamado directamente
if __name__ == "__main__":
    main()
