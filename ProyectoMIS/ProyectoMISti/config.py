import psycopg2

def conectar():
    try:
        conexion = psycopg2.connect(
            user="postgres",
            password="123456",
            host="localhost",
            port="5432",
            database="miscelanea1"
        )
        return conexion
    except (Exception, psycopg2.Error) as error:
        print("Error al conectar a PostgreSQL:", error)
        return None  # Retorna None si falla la conexión

def desconectar(conexion):
    if conexion is not None:
        conexion.close()
        print("Conexión cerrada")

# TEST DE CONEXIÓN
if __name__ == "__main__":
    conexion = conectar()
    if conexion is not None:
        print("Conexión establecida correctamente")
        desconectar(conexion)
    else:
        print("No se pudo establecer la conexión")
