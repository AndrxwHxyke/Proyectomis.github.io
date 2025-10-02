# app.py — Versión corregida y completa
import os
from datetime import datetime, timedelta, time
from flask import (
    Flask, render_template, request, redirect, session,
    url_for, flash, abort, jsonify, send_from_directory
)
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from psycopg2.extras import RealDictCursor
from reportlab.lib.pagesizes import letter
from reportlab.pdfgen import canvas
from config import conectar, desconectar

# ----------------- CONFIG -----------------
app = Flask(__name__)
app.secret_key = 'cambia_esta_clave_en_produccion'

# Carpetas
CARPETA_FACTURAS = os.path.join(os.getcwd(), 'factura')           # para PDFs de factura
CARPETA_UPLOADS = os.path.join(os.getcwd(), 'static', 'uploads')  # para imágenes de productos

os.makedirs(CARPETA_FACTURAS, exist_ok=True)
os.makedirs(CARPETA_UPLOADS, exist_ok=True)

# Extensiones permitidas para imágenes
ALLOWED_IMAGE_EXT = {'png', 'jpg', 'jpeg', 'gif'}


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_IMAGE_EXT


# ----------------- UTIL / PDF -----------------
def generar_pdf_factura(venta_id, cliente, detalles, total_final):
    """
    Genera un PDF sencillo de factura con reportlab y devuelve el nombre del archivo.
    """
    if not os.path.exists(CARPETA_FACTURAS):
        os.makedirs(CARPETA_FACTURAS)

    ruta_archivo = os.path.join(CARPETA_FACTURAS, f"factura_{venta_id}.pdf")
    c = canvas.Canvas(ruta_archivo, pagesize=letter)

    try:
        # Encabezado
        c.setFont("Helvetica-Bold", 18)
        c.drawCentredString(300, 750, "FACTURA DE VENTA")

        c.setFont("Helvetica", 12)
        c.drawString(50, 720, f"Factura ID: {venta_id}")
        c.drawString(50, 700, f"Cliente: {cliente}")
        c.drawString(400, 720, f"Fecha: {datetime.now().strftime('%d/%m/%Y %H:%M')}")

        # Tabla de productos
        y = 670
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y, "Producto")
        c.drawString(300, y, "Cantidad")
        c.drawString(400, y, "Subtotal")
        c.line(50, y-2, 500, y-2)
        y -= 20

        c.setFont("Helvetica", 12)
        for detalle in detalles:
            c.drawString(50, y, detalle)
            y -= 18
            if y < 50:
                c.showPage()
                y = 750

        # Total
        y -= 10
        c.setFont("Helvetica-Bold", 12)
        c.drawString(50, y, f"Total a Pagar: ${total_final:.2f}")

        c.showPage()
    finally:
        c.save()

    return os.path.basename(ruta_archivo)


# ----------------- HELPERS DE ROL -----------------
def is_admin():
    return session.get('rol') == 'admin'


def is_employee():
    return session.get('rol') == 'empleado'


def has_access():
    return is_admin() or is_employee()


# ----------------- PROTEGER RUTAS -----------------
@app.before_request
def require_login():
    rutas_publicas = ['home', 'login', 'register', 'static', 'descargar_factura']
    endpoint = (request.endpoint or '').split('.')[-1]

    if endpoint in rutas_publicas:
        return None

    # permitir acceso a endpoints estáticos
    if request.path.startswith('/static/'):
        return None

    if 'rol' not in session:
        return redirect(url_for('login'))

    # restricciones: empleado no puede acceder a ciertas rutas
    rol = session.get('rol')
    if rol == 'empleado' and endpoint in ['reportes', 'usuarios']:
        return abort(403)
    return None


# ----------------- RUTAS -----------------
@app.route('/ProyectoMISti/')
def home():
    return redirect(url_for('login'))


# ---------- LOGIN ----------
@app.route('/ProyectoMISti/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()

        if not username or not password:
            flash("Usuario y contraseña son obligatorios.", "warning")
            return render_template('login.html')

        conexion = conectar()
        if not conexion:
            flash("Error: no se pudo conectar a la base de datos.", "danger")
            return render_template('login.html')

        try:
            cur = conexion.cursor(cursor_factory=RealDictCursor)
            cur.execute("SELECT * FROM usuarios WHERE usuario = %s", (username,))
            user = cur.fetchone()
        except Exception as e:
            flash(f"Error al buscar usuario: {str(e)}", "danger")
            user = None
        finally:
            try:
                cur.close()
            except Exception:
                pass
            desconectar(conexion)

        if not user:
            flash("Usuario no encontrado.", "danger")
            return render_template('login.html')

        stored = user.get('clave') or ''
        valid = False
        try:
            valid = check_password_hash(stored, password)
        except Exception:
            valid = (stored == password)  # fallback insecure (no recomendado)

        if not valid:
            flash("Contraseña incorrecta.", "danger")
            return render_template('login.html')

        session['usuario'] = user['usuario']
        session['rol'] = (user.get('rol') or '').strip().lower()
        session['usuario_id'] = user.get('id')

        # actualizar ultimo_acceso
        try:
            conexion = conectar()
            cur = conexion.cursor()
            cur.execute("UPDATE usuarios SET ultimo_acceso = %s WHERE id = %s",
                        (datetime.now(), user['id']))
            conexion.commit()
        except Exception:
            pass
        finally:
            try:
                cur.close()
            except Exception:
                pass
            desconectar(conexion)

        flash(f"Bienvenido, {user['usuario']} 👋", "success")
        return redirect(url_for('index'))

    return render_template('login.html')


# ---------- LOGOUT ----------
@app.route('/ProyectoMISti/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


# ---------- REGISTER ----------
@app.route('/ProyectoMISti/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        nombre_completo = request.form.get('nombre', '').strip()
        email = request.form.get('email', '').strip()
        telefono = request.form.get('telefono', '').strip()
        direccion = request.form.get('direccion', '').strip()
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '').strip()
        rol = (request.form.get('role', 'cliente') or 'cliente').strip().lower()

        if not username or not password or not email:
            flash("Usuario, contraseña y correo son obligatorios.", "warning")
            return render_template('register.html')

        password_hash = generate_password_hash(password)

        conexion = conectar()
        if not conexion:
            flash("Error: no se pudo conectar a la base de datos.", "danger")
            return render_template('register.html')

        try:
            cur = conexion.cursor(cursor_factory=RealDictCursor)
            cur.execute("SELECT id FROM usuarios WHERE usuario=%s OR correo=%s", (username, email))
            if cur.fetchone():
                flash("Usuario o correo ya registrado.", "warning")
                return render_template('register.html')

            cur.execute(
                """
                INSERT INTO usuarios (usuario, clave, rol, nombre, correo, telefono, direccion, fecha_registro)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                """,
                (username, password_hash, rol, nombre_completo, email, telefono, direccion, datetime.now())
            )
            conexion.commit()
            flash("Registro exitoso. Inicia sesión.", "success")
            return redirect(url_for('login'))
        except Exception as e:
            conexion.rollback()
            flash(f"Error al registrar usuario: {str(e)}", "danger")
        finally:
            try:
                cur.close()
            except Exception:
                pass
            desconectar(conexion)

    return render_template('register.html')


# ---------- INDEX ----------
@app.route('/ProyectoMISti/index')
def index():
    if 'rol' not in session:
        flash("Debes iniciar sesión primero.", "warning")
        return redirect(url_for('login'))

    productos = []
    conexion = conectar()
    if not conexion:
        flash("Error: no se pudo conectar a la base de datos.", "danger")
    else:
        try:
            cur = conexion.cursor(cursor_factory=RealDictCursor)
            cur.execute("SELECT * FROM productos ORDER BY nombre ASC")
            productos = cur.fetchall()
        except Exception as e:
            flash(f"Error al cargar productos: {str(e)}", "danger")
        finally:
            try:
                cur.close()
            except Exception:
                pass
            desconectar(conexion)

    # Contar reservas del usuario (si es cliente)
    reservas_count = 0
    if session.get('rol') == 'cliente' and session.get('usuario'):
        conexion2 = conectar()
        if conexion2:
            try:
                cur2 = conexion2.cursor()
                cur2.execute("SELECT COALESCE(SUM(cantidad),0) FROM reservas WHERE usuario = %s", (session.get('usuario'),))
                row = cur2.fetchone()
                reservas_count = int(row[0] or 0)
            except Exception:
                reservas_count = 0
            finally:
                try:
                    cur2.close()
                except Exception:
                    pass
                desconectar(conexion2)

    return render_template('index.html', usuario=session.get('usuario'), rol=session.get('rol'), productos=productos, reservas_count=reservas_count)


# ---------- INVENTARIO ----------
@app.route('/ProyectoMISti/inventario')
def inventario():
    if 'rol' not in session:
        flash("⚠️ Debes iniciar sesión primero.", "warning")
        return redirect(url_for('login'))

    data = []
    conexion = conectar()
    if not conexion:
        flash("❌ No se pudo conectar a la base de datos.", "danger")
    else:
        cur = conexion.cursor(cursor_factory=RealDictCursor)
        try:
            cur.execute("SELECT * FROM productos ORDER BY id ASC")
            data = cur.fetchall()
        except Exception as e:
            flash(f"❌ Error al cargar inventario: {str(e)}", "danger")
        finally:
            try:
                cur.close()
            except Exception:
                pass
            desconectar(conexion)

    return render_template('inventario.html', inventario=data, usuario=session.get('usuario'), rol=session.get('rol'))


@app.route('/ProyectoMISti/inventario/mas_vendido')
def producto_mas_vendido():
    if 'rol' not in session:
        return jsonify({'error': 'login_required'}), 401

    conexion = conectar()
    if not conexion:
        return jsonify({'error': 'db_connection_failed'}), 500

    cur = conexion.cursor(cursor_factory=RealDictCursor)
    try:
        # Sumar cantidades por producto y ordenar desc
        cur.execute("""
            SELECT p.id, p.nombre, COALESCE(SUM(dv.cantidad),0) AS total_vendido
            FROM productos p
            LEFT JOIN detalle_venta dv ON p.id = dv.fk_prod_id
            GROUP BY p.id, p.nombre
            ORDER BY total_vendido DESC
            LIMIT 1
        """)
        row = cur.fetchone()
        if not row:
            return jsonify({'producto': None, 'total_vendido': 0})
        return jsonify({'producto': row.get('nombre'), 'total_vendido': int(row.get('total_vendido') or 0), 'product_id': row.get('id')})
    except Exception as e:
        print('Error producto_mas_vendido:', e)
        return jsonify({'error': str(e)}), 500
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)


@app.route('/ProyectoMISti/inventario/menos_vendido')
def producto_menos_vendido():
    if 'rol' not in session:
        return jsonify({'error': 'login_required'}), 401

    conexion = conectar()
    if not conexion:
        return jsonify({'error': 'db_connection_failed'}), 500

    cur = conexion.cursor(cursor_factory=RealDictCursor)
    try:
        # Menos vendido (incluye productos con 0 ventas)
        cur.execute("""
            SELECT p.id, p.nombre, COALESCE(SUM(dv.cantidad),0) AS total_vendido
            FROM productos p
            LEFT JOIN detalle_venta dv ON p.id = dv.fk_prod_id
            GROUP BY p.id, p.nombre
            ORDER BY total_vendido ASC
            LIMIT 1
        """)
        row = cur.fetchone()
        if not row:
            return jsonify({'producto': None, 'total_vendido': 0})
        return jsonify({'producto': row.get('nombre'), 'total_vendido': int(row.get('total_vendido') or 0), 'product_id': row.get('id')})
    except Exception as e:
        print('Error producto_menos_vendido:', e)
        return jsonify({'error': str(e)}), 500
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)


@app.route('/ProyectoMISti/producto/<int:product_id>/historial')
def producto_historial(product_id):
    """Muestra el historial de ventas detallado para un producto.
    Parámetros GET opcionales: start_date (YYYY-MM-DD), end_date (YYYY-MM-DD)
    """
    if 'rol' not in session:
        flash("⚠️ Debes iniciar sesión primero.", "warning")
        return redirect(url_for('login'))

    usuario = session.get('usuario')
    rol = session.get('rol')

    start_str = request.args.get('start_date')
    end_str = request.args.get('end_date')
    start_dt = None
    end_dt = None
    try:
        if start_str:
            start_dt = datetime.strptime(start_str, '%Y-%m-%d')
        if end_str:
            # include the whole end day by adding one day and using < end_dt
            end_dt = datetime.strptime(end_str, '%Y-%m-%d') + timedelta(days=1)
    except Exception:
        start_dt = None
        end_dt = None

    conexion = conectar()
    if not conexion:
        flash("❌ Error: no se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('inventario'))

    cur = conexion.cursor(cursor_factory=RealDictCursor)
    ventas_detalle = []
    producto = None
    total_cantidad = 0
    total_ingresos = 0
    try:
        # obtener info del producto
        cur.execute("SELECT id, nombre, categoria FROM productos WHERE id = %s", (product_id,))
        producto = cur.fetchone()

        params = [product_id]
        where_clauses = ["dv.fk_prod_id = %s"]
        if start_dt and end_dt:
            where_clauses.append("v.fecha >= %s AND v.fecha < %s")
            params.extend([start_dt, end_dt])

        where_sql = ' AND '.join(where_clauses)

        sql = f"""
            SELECT dv.cantidad, dv.precio_unitario, dv.subtotal, v.vent_id, v.fecha, v.cliente, u.nombre AS usuario
            FROM detalle_venta dv
            JOIN ventas v ON dv.fk_vent_id = v.vent_id
            LEFT JOIN usuarios u ON v.fk_usuario_id_usuarios = u.id
            WHERE {where_sql}
            ORDER BY v.fecha DESC
        """

        cur.execute(sql, tuple(params))
        ventas_detalle = cur.fetchall()

        # totales
        for row in ventas_detalle:
            total_cantidad += int(row.get('cantidad') or 0)
            total_ingresos += float(row.get('subtotal') or 0)
    except Exception as e:
        flash(f"❌ Error al cargar historial del producto: {str(e)}", "danger")
        ventas_detalle = []
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return render_template('product_sales_history.html', producto=producto, ventas=ventas_detalle,
                           total_cantidad=total_cantidad, total_ingresos=total_ingresos,
                           filtro_start=start_str or '', filtro_end=end_str or '', usuario=usuario, rol=rol)


@app.route('/ProyectoMISti/inventario/agregar', methods=['POST'])
def agregar_producto():
    if not has_access():
        flash("⚠️ Acceso no autorizado.", "danger")
        return redirect(url_for('inventario'))

    nombre = request.form.get('nombre', '').strip()
    categoria = request.form.get('categoria', '').strip()
    cantidad = request.form.get('cantidad', 0, type=int)
    precio = request.form.get('precio', 0, type=float)

    # Manejo de imagen
    imagen_file = request.files.get('imagen')
    imagen_nombre = None

    if imagen_file and imagen_file.filename:
        if allowed_file(imagen_file.filename):
            filename = secure_filename(imagen_file.filename)
            # Para evitar sobreescrituras, añadimos timestamp
            ts = datetime.now().strftime("%Y%m%d%H%M%S")
            filename_safe = f"{ts}_{filename}"
            save_path = os.path.join(CARPETA_UPLOADS, filename_safe)
            imagen_file.save(save_path)
            imagen_nombre = filename_safe
        else:
            flash("Formato de imagen no permitido. Usa png/jpg/jpeg/gif.", "warning")
            return redirect(url_for('inventario'))

    if not nombre or precio <= 0 or cantidad < 0:
        flash("❌ Nombre, precio (>0) y cantidad (≥0) son obligatorios.", "warning")
        return redirect(url_for('inventario'))

    conexion = conectar()
    if not conexion:
        flash("❌ No se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('inventario'))

    cur = conexion.cursor()
    try:
        cur.execute(
            "INSERT INTO productos (nombre, categoria, cantidad, precio, imagen) VALUES (%s, %s, %s, %s, %s)",
            (nombre, categoria, cantidad, precio, imagen_nombre)
        )
        conexion.commit()
        flash("✅ Producto agregado correctamente.", "success")
    except Exception as e:
        conexion.rollback()
        flash(f"❌ Error al agregar producto: {str(e)}", "danger")
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return redirect(url_for('inventario'))


@app.route('/ProyectoMISti/inventario/editar/<int:id>', methods=['GET', 'POST'])
def editar_producto(id):
    if not has_access():
        flash("⚠️ Acceso no autorizado.", "danger")
        return redirect(url_for('inventario'))

    producto = None
    conexion = conectar()
    if not conexion:
        flash("❌ No se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('inventario'))

    cur = conexion.cursor(cursor_factory=RealDictCursor)
    try:
        if request.method == 'POST':
            nombre = request.form.get('nombre', '').strip()
            categoria = request.form.get('categoria', '').strip()
            try:
                cantidad = int(request.form.get('cantidad', 0))
            except ValueError:
                cantidad = -1
            try:
                precio = float(request.form.get('precio', 0))
            except ValueError:
                precio = -1

            imagen_file = request.files.get('imagen')
            imagen_nombre = None
            if imagen_file and imagen_file.filename:
                if allowed_file(imagen_file.filename):
                    filename = secure_filename(imagen_file.filename)
                    ts = datetime.now().strftime("%Y%m%d%H%M%S")
                    filename_safe = f"{ts}_{filename}"
                    save_path = os.path.join(CARPETA_UPLOADS, filename_safe)
                    imagen_file.save(save_path)
                    imagen_nombre = filename_safe
                else:
                    flash("Formato de imagen no permitido. Usa png/jpg/jpeg/gif.", "warning")
                    return redirect(url_for('editar_producto', id=id))

            if not nombre or precio <= 0 or cantidad < 0:
                flash("❌ Datos inválidos: revisa nombre, precio (>0) y cantidad (≥0).", "warning")
            else:
                if imagen_nombre:
                    cur.execute(
                        "UPDATE productos SET nombre=%s, categoria=%s, cantidad=%s, precio=%s, imagen=%s WHERE id=%s",
                        (nombre, categoria, cantidad, precio, imagen_nombre, id)
                    )
                else:
                    cur.execute(
                        "UPDATE productos SET nombre=%s, categoria=%s, cantidad=%s, precio=%s WHERE id=%s",
                        (nombre, categoria, cantidad, precio, id)
                    )
                conexion.commit()
                flash("✅ Producto actualizado correctamente.", "success")
                return redirect(url_for('inventario'))

        cur.execute("SELECT * FROM productos WHERE id=%s", (id,))
        producto = cur.fetchone()
    except Exception as e:
        flash(f"❌ Error al editar producto: {str(e)}", "danger")
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    if not producto:
        abort(404)

    return render_template('editar_producto.html', producto=producto, usuario=session.get('usuario'), rol=session.get('rol'))


@app.route('/ProyectoMISti/inventario/eliminar/<int:id>', methods=['POST'])
def eliminar_producto(id):
    if not has_access():
        flash("⚠️ Acceso no autorizado.", "danger")
        return redirect(url_for('inventario'))

    conexion = conectar()
    if not conexion:
        flash("❌ No se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('inventario'))

    cur = conexion.cursor()
    try:
        # Antes de borrar, intentar eliminar archivo de imagen asociado (si existe)
        cur.execute("SELECT imagen FROM productos WHERE id=%s", (id,))
        row = cur.fetchone()
        if row and row[0]:
            try:
                img_path = os.path.join(CARPETA_UPLOADS, row[0])
                if os.path.exists(img_path):
                    os.remove(img_path)
            except Exception:
                pass

        cur.execute("DELETE FROM productos WHERE id=%s", (id,))
        conexion.commit()
        flash("✅ Producto eliminado correctamente.", "success")
    except Exception as e:
        conexion.rollback()
        print(f"[ERROR ELIMINAR PRODUCTO] id={id} error={str(e)}")
        flash(f"❌ Error al eliminar producto: {str(e)}", "danger")
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return redirect(url_for('inventario'))


# ---------- VENTAS ----------
@app.route('/ProyectoMISti/ventas')
def ventas():
    if 'rol' not in session:
        flash("⚠️ Debes iniciar sesión primero.", "warning")
        return redirect(url_for('login'))

    usuario = session.get('usuario')
    rol = session.get('rol')

    ventas_data = []
    productos = []

    conexion = conectar()
    if not conexion:
        flash("❌ No se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('index'))

    try:
        cur = conexion.cursor(cursor_factory=RealDictCursor)

        if rol in ('admin', 'empleado'):
            cur.execute("SELECT * FROM ventas ORDER BY vent_id DESC")
            ventas_data = cur.fetchall()
        else:
            ventas_data = []

        cur.execute("SELECT id, nombre, precio FROM productos ORDER BY nombre ASC")
        productos = cur.fetchall()
    except Exception as e:
        flash(f"❌ Error al cargar ventas o productos: {str(e)}", "danger")
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return render_template('ventas.html', ventas=ventas_data, productos=productos, usuario=usuario, rol=rol)


@app.route('/ProyectoMISti/get_precio')
def get_precio():
    producto_id = request.args.get('id')
    conexion = conectar()
    precio = 0
    if conexion:
        cur = conexion.cursor()
        try:
            cur.execute("SELECT precio FROM productos WHERE id = %s", (producto_id,))
            resultado = cur.fetchone()
            if resultado:
                # resultado puede ser tupla o dict, manejamos ambos casos
                precio = resultado[0] if isinstance(resultado, tuple) else resultado.get('precio', 0)
        except Exception as e:
            print("Error al obtener precio:", e)
        finally:
            cur.close()
            desconectar(conexion)
    return jsonify({'precio': precio})


@app.route('/ProyectoMISti/generar_factura', methods=['POST'])
def generar_factura():
    if 'rol' not in session:
        flash("⚠️ Debes iniciar sesión primero.", "warning")
        return redirect(url_for('login'))

    cliente = request.form.get('cliente', '').strip()
    metodo_pago = request.form.get('metodo_pago', '').strip()
    try:
        descuento = float(request.form.get('descuento', 0) or 0)
    except ValueError:
        descuento = 0.0

    productos_ids = request.form.getlist('producto_id[]') or request.form.getlist('producto_id')
    cantidades = request.form.getlist('cantidad[]') or request.form.getlist('cantidad')

    if not cliente or not metodo_pago:
        flash("❌ Cliente y método de pago son obligatorios.", "danger")
        return redirect(url_for('ventas'))

    if not productos_ids or not cantidades or len(productos_ids) != len(cantidades):
        flash("❌ Debes seleccionar al menos un producto con cantidad válida.", "danger")
        return redirect(url_for('ventas'))

    usuario_id = session.get('usuario_id')
    if not usuario_id:
        flash("❌ No se encontró un usuario asociado a tu sesión.", "danger")
        return redirect(url_for('ventas'))

    conexion = conectar()
    if not conexion:
        flash("❌ Error: no se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('ventas'))

    cur = conexion.cursor(cursor_factory=RealDictCursor)
    total = 0.0
    product_rows = []

    try:
        for i in range(len(productos_ids)):
            producto_id = int(productos_ids[i])
            cantidad = int(cantidades[i])

            cur.execute("SELECT * FROM productos WHERE id=%s FOR UPDATE", (producto_id,))
            producto = cur.fetchone()
            if not producto:
                raise ValueError(f"Producto con ID {producto_id} no encontrado.")

            disponible = producto.get('cantidad') or 0
            if cantidad > disponible:
                raise ValueError(f"No hay suficiente stock de {producto.get('nombre')} (disponible {disponible}).")

            precio = float(producto['precio'])
            subtotal = precio * cantidad
            total += subtotal
            product_rows.append((producto_id, producto['nombre'], cantidad, precio, subtotal))

            cur.execute("UPDATE productos SET cantidad = cantidad - %s WHERE id = %s", (cantidad, producto_id))

        total_final = total - (total * descuento / 100)

        cur.execute("""
            INSERT INTO ventas (cliente, total, metodo_pago, estado, fecha, fk_usuario_id_usuarios)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING vent_id
        """, (cliente, total_final, metodo_pago, "Pagada", datetime.now(), usuario_id))

        venta_row = cur.fetchone()
        venta_id = venta_row['vent_id'] if venta_row and isinstance(venta_row, dict) else (venta_row[0] if venta_row else None)
        if not venta_id:
            raise ValueError("No se pudo generar el registro de venta.")

        for prod_id, nombre, cant, precio, subtotal in product_rows:
            cur.execute("""
                INSERT INTO detalle_venta (fk_vent_id, fk_prod_id, cantidad, precio_unitario, subtotal)
                VALUES (%s, %s, %s, %s, %s)
            """, (venta_id, prod_id, cant, precio, subtotal))

        detalles_texto = [f"{nombre} x {cant} = ${subtotal:.2f}" for _, nombre, cant, _, subtotal in product_rows]
        archivo_pdf = generar_pdf_factura(venta_id, cliente, detalles_texto, total_final)

        cur.execute("""
            INSERT INTO historial (tipo, descripcion, monto, archivo, fecha)
            VALUES (%s, %s, %s, %s, %s)
        """, ("Venta", f"Venta de factura #{venta_id}", total_final, archivo_pdf, datetime.now()))

        conexion.commit()
        flash(f"✅ Factura #{venta_id} generada correctamente.", "success")
    except Exception as e:
        conexion.rollback()
        flash(f"❌ Error al generar la factura: {str(e)}", "danger")
        print("Error generar_factura():", e)
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return redirect(url_for('historial'))


@app.route('/ProyectoMISti/facturas/<path:filename>')
def descargar_factura(filename):
    file_path = os.path.join(CARPETA_FACTURAS, filename)
    if not os.path.exists(file_path):
        flash("❌ Factura no encontrada.", "danger")
        return redirect(url_for("historial"))
    return send_from_directory(CARPETA_FACTURAS, filename, as_attachment=True)


# ---------- GASTOS ----------
@app.route('/ProyectoMISti/gastos', methods=['GET', 'POST'])
def gastos():
    if 'rol' not in session:
        flash("⚠️ Debes iniciar sesión primero.", "warning")
        return redirect(url_for('login'))

    usuario_id = session.get('usuario_id')
    usuario = session.get('usuario')
    rol = session.get('rol')

    conexion = conectar()
    if not conexion:
        flash("❌ Error: no se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('index'))

    cur = conexion.cursor(cursor_factory=RealDictCursor)

    try:
        if request.method == 'POST':
            detalle = request.form.get('detalle', '').strip()
            valor_raw = request.form.get('valor', '').strip()

            if not detalle or not valor_raw:
                flash("⚠️ Detalle y valor son obligatorios.", "warning")
            else:
                try:
                    valor = float(valor_raw)
                    cur.execute(
                        """
                        INSERT INTO gastos (detalle, valor, usuario_id, fecha) 
                        VALUES (%s, %s, %s, %s)
                        """,
                        (detalle, valor, usuario_id, datetime.now())
                    )
                    conexion.commit()
                    flash("✅ Gasto agregado correctamente.", "success")
                except ValueError:
                    flash("❌ El valor del gasto debe ser un número válido.", "danger")
                except Exception as e:
                    conexion.rollback()
                    flash(f"❌ Error al registrar el gasto: {str(e)}", "danger")

        cur.execute("""
            SELECT g.id, g.detalle, g.valor, g.fecha, u.nombre AS usuario
            FROM gastos g
            JOIN usuarios u ON g.usuario_id = u.id
            ORDER BY g.fecha DESC
        """)
        data = cur.fetchall()
    except Exception as e:
        conexion.rollback()
        flash(f"❌ Error al cargar los gastos: {str(e)}", "danger")
        data = []
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return render_template('gastos.html', gastos=data, usuario=usuario, rol=rol)


# ---------- REPORTES ----------
@app.route('/ProyectoMISti/reportes')
def reportes():
    if 'rol' not in session:
        flash("⚠️ Debes iniciar sesión primero.", "warning")
        return redirect(url_for('login'))

    usuario = session.get('usuario')
    rol = session.get('rol')

    # Parámetros de filtro (GET)
    date_str = request.args.get('date')  # formato YYYY-MM-DD
    ventas_q = (request.args.get('ventas_q') or '').strip()
    gastos_q = (request.args.get('gastos_q') or '').strip()

    # Preparar rangos de fecha si se recibió una fecha
    date_start = None
    date_end = None
    if date_str:
        try:
            d = datetime.strptime(date_str, '%Y-%m-%d').date()
            date_start = datetime.combine(d, time.min)
            date_end = date_start + timedelta(days=1)
        except Exception:
            date_start = None
            date_end = None

    conexion = conectar()
    if not conexion:
        flash("❌ Error: no se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('index'))

    cur = conexion.cursor(cursor_factory=RealDictCursor)
    try:
        # Totales filtrados
        total_ventas = 0
        total_gastos = 0

        ventas_params = []
        ventas_where = []
        if date_start and date_end:
            ventas_where.append("v.fecha >= %s AND v.fecha < %s")
            ventas_params.extend([date_start, date_end])
        if ventas_q:
            ventas_where.append("(u.nombre ILIKE %s OR CAST(v.total AS TEXT) ILIKE %s)")
            ventas_params.extend([f"%{ventas_q}%", f"%{ventas_q}%"])

        ventas_where_sql = (' WHERE ' + ' AND '.join(ventas_where)) if ventas_where else ''

        cur.execute(f"SELECT COALESCE(SUM(v.total),0) AS total FROM ventas v JOIN usuarios u ON v.fk_usuario_id_usuarios = u.id {ventas_where_sql}", tuple(ventas_params))
        total_ventas = cur.fetchone()['total']

        gastos_params = []
        gastos_where = []
        if date_start and date_end:
            gastos_where.append("g.fecha >= %s AND g.fecha < %s")
            gastos_params.extend([date_start, date_end])
        if gastos_q:
            gastos_where.append("(u.nombre ILIKE %s OR g.detalle ILIKE %s OR CAST(g.valor AS TEXT) ILIKE %s)")
            gastos_params.extend([f"%{gastos_q}%", f"%{gastos_q}%", f"%{gastos_q}%"])

        gastos_where_sql = (' WHERE ' + ' AND '.join(gastos_where)) if gastos_where else ''

        cur.execute(f"SELECT COALESCE(SUM(g.valor),0) AS total FROM gastos g JOIN usuarios u ON g.usuario_id = u.id {gastos_where_sql}", tuple(gastos_params))
        total_gastos = cur.fetchone()['total']

        balance = (total_ventas or 0) - (total_gastos or 0)

        # Listado de ventas con filtros
        cur.execute(f"SELECT v.fecha, u.nombre AS usuario, v.total FROM ventas v JOIN usuarios u ON v.fk_usuario_id_usuarios = u.id {ventas_where_sql} ORDER BY v.fecha DESC", tuple(ventas_params))
        ventas = cur.fetchall()

        # Listado de gastos con filtros
        cur.execute(f"SELECT g.fecha, u.nombre AS usuario, g.detalle, g.valor FROM gastos g JOIN usuarios u ON g.usuario_id = u.id {gastos_where_sql} ORDER BY g.fecha DESC", tuple(gastos_params))
        gastos = cur.fetchall()
    except Exception as e:
        conexion.rollback()
        flash(f"❌ Error al cargar los reportes: {str(e)}", "danger")
        total_ventas, total_gastos, balance, ventas, gastos = 0, 0, 0, [], []
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return render_template('reportes.html',
                           total_ventas=total_ventas,
                           total_gastos=total_gastos,
                           balance=balance,
                           ventas=ventas,
                           gastos=gastos,
                           usuario=usuario,
                           rol=rol,
                           filtro_fecha=date_str or '',
                           filtro_ventas_q=ventas_q,
                           filtro_gastos_q=gastos_q)


# ---------- HISTORIAL ----------
@app.route("/ProyectoMISti/historial")
def historial():
    if 'rol' not in session:
        flash("⚠️ Debes iniciar sesión primero.", "danger")
        return redirect(url_for("login"))

    usuario = session.get("usuario")
    rol = session.get("rol")
    historial_ventas = []

    conexion = conectar()
    if not conexion:
        flash("❌ Error: no se pudo conectar a la base de datos.", "danger")
        return redirect(url_for("index"))

    # Soporte para filtro por fecha (GET date=YYYY-MM-DD)
    date_str = request.args.get('date')
    date_start = None
    date_end = None
    if date_str:
        try:
            d = datetime.strptime(date_str, '%Y-%m-%d').date()
            date_start = datetime.combine(d, time.min)
            date_end = date_start + timedelta(days=1)
        except Exception:
            date_start = None
            date_end = None

    cur = conexion.cursor(cursor_factory=RealDictCursor)
    try:
        if date_start and date_end:
            cur.execute("""
                SELECT id, tipo, descripcion, monto, archivo, fecha
                FROM historial
                WHERE fecha >= %s AND fecha < %s
                ORDER BY fecha DESC
            """, (date_start, date_end))
        else:
            cur.execute("""
                SELECT id, tipo, descripcion, monto, archivo, fecha
                FROM historial
                ORDER BY fecha DESC
            """)
        historial_ventas = cur.fetchall()
    except Exception as e:
        flash(f"❌ Error al cargar el historial: {str(e)}", "danger")
        historial_ventas = []
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    # calcular cantidad total de unidades reservadas (badge) si hay sesión
    reservas_count = 0
    if session.get('rol') == 'cliente' and session.get('usuario'):
        try:
            conexion2 = conectar()
            if conexion2:
                cur2 = conexion2.cursor()
                cur2.execute("SELECT COALESCE(SUM(cantidad),0) FROM reservas WHERE usuario = %s", (session.get('usuario'),))
                row = cur2.fetchone()
                reservas_count = int(row[0] or 0)
                try:
                    cur2.close()
                except Exception:
                    pass
                desconectar(conexion2)
        except Exception:
            reservas_count = 0

    return render_template("historial.html", ventas=historial_ventas, usuario=usuario, rol=rol, filtro_fecha=date_str or '', reservas_count=reservas_count)


@app.route('/ProyectoMISti/historial_cliente')
def historial_cliente():
    if 'rol' not in session or session['rol'] != 'cliente':
        flash("⚠️ Acceso no autorizado.", "danger")
        return redirect(url_for('login'))

    usuario = session['usuario']
    historial_reservas = []

    conexion = conectar()
    if conexion:
        try:
            cur = conexion.cursor(cursor_factory=RealDictCursor)
            cur.execute("""
                SELECT id, producto, cantidad, fecha
                FROM historial_cliente
                WHERE usuario = %s
                ORDER BY fecha DESC
            """, (usuario,))
            historial_reservas = cur.fetchall()
        except Exception as e:
            flash(f"❌ Error al cargar historial: {str(e)}", "danger")
        finally:
            try:
                cur.close()
            except Exception:
                pass
            desconectar(conexion)

    return render_template("historial_cliente.html", historial=historial_reservas, usuario=usuario)


@app.route('/ProyectoMISti/reservar/<int:producto_id>', methods=['POST'])
def reservar_producto_cliente(producto_id):
    if 'rol' not in session or session['rol'] != 'cliente':
        flash("⚠️ Debes iniciar sesión como cliente.", "danger")
        return redirect(url_for('login'))

    usuario = session['usuario']
    cantidad = request.form.get('cantidad', 1, type=int)

    conexion = conectar()
    if not conexion:
        flash("❌ No se pudo conectar a la base de datos.", "danger")
        return redirect(url_for('index'))

    cur = conexion.cursor()
    try:
        cur.execute("SELECT nombre FROM productos WHERE id = %s", (producto_id,))
        producto = cur.fetchone()
        if not producto:
            flash("❌ Producto no encontrado.", "danger")
            return redirect(url_for('index'))

        nombre_prod = producto[0] if isinstance(producto, tuple) else producto.get('nombre')

        # Si ya existe una reserva para este usuario y producto, sumar cantidades
        cur.execute("SELECT id, cantidad FROM reservas WHERE usuario=%s AND producto=%s", (usuario, nombre_prod))
        existing = cur.fetchone()
        if existing:
            try:
                cur.execute("UPDATE reservas SET cantidad = cantidad + %s, fecha_reserva = NOW() WHERE id = %s", (cantidad, existing[0] if isinstance(existing, tuple) else existing.get('id')))
            except Exception:
                # try dict access
                cur.execute("UPDATE reservas SET cantidad = cantidad + %s, fecha_reserva = NOW() WHERE id = %s", (cantidad, existing.get('id')))
        else:
            cur.execute(
                "INSERT INTO reservas (usuario, producto, cantidad, fecha_reserva) VALUES (%s, %s, %s, NOW())",
                (usuario, nombre_prod, cantidad)
            )

        conexion.commit()
        flash(f"✅ Reserva de {cantidad}x realizada.", "success")
    except Exception as e:
        conexion.rollback()
        flash(f"❌ Error al reservar producto: {str(e)}", "danger")
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return redirect(url_for('reservas'))


@app.route('/ProyectoMISti/reservas')
def reservas():
    if 'rol' not in session or session['rol'] != 'cliente':
        flash("⚠️ Acceso no autorizado.", "danger")
        return redirect(url_for('login'))

    usuario = session['usuario']
    reservas = []
    conexion = conectar()
    if conexion:
        try:
            cur = conexion.cursor(cursor_factory=RealDictCursor)
            # Traer reservas junto con precio e imagen del producto si existe
            cur.execute("""
                SELECT r.id, r.producto, r.cantidad, r.fecha_reserva, p.precio, p.imagen, p.id AS producto_id
                FROM reservas r
                LEFT JOIN productos p ON r.producto = p.nombre
                WHERE r.usuario = %s
                ORDER BY r.fecha_reserva DESC
            """, (usuario,))
            reservas = cur.fetchall()
            # calcular subtotal y total
            for row in reservas:
                precio = float(row['precio']) if row.get('precio') else 0.0
                row['subtotal'] = precio * (int(row['cantidad']) if row.get('cantidad') else 0)
            total_carrito = sum(r.get('subtotal', 0) for r in reservas)
        except Exception as e:
            flash(f"❌ Error al cargar reservas: {str(e)}", "danger")
        finally:
            try:
                cur.close()
            except Exception:
                pass
            desconectar(conexion)

    # calcular cantidad total de unidades reservadas (para badge)
    reservas_count = 0
    try:
        reservas_count = sum(int(r.get('cantidad') or 0) for r in reservas)
    except Exception:
        reservas_count = 0

    return render_template('reservas.html', reservas=reservas, usuario=usuario, total_carrito=locals().get('total_carrito', 0), rol=session.get('rol'), reservas_count=reservas_count)


@app.route('/ProyectoMISti/reservas/<int:id>/eliminar', methods=['POST'])
def eliminar_reserva(id):
    if 'rol' not in session or session['rol'] != 'cliente':
        flash("⚠️ Acceso no autorizado.", "danger")
        return redirect(url_for('login'))

    conexion = conectar()
    if not conexion:
        flash("❌ Error de conexión.", "danger")
        return redirect(url_for('reservas'))

    cur = conexion.cursor()
    try:
        cur.execute("DELETE FROM reservas WHERE id=%s", (id,))
        conexion.commit()
        flash("✅ Reserva eliminada.", "success")
    except Exception as e:
        conexion.rollback()
        flash(f"❌ Error al eliminar reserva: {str(e)}", "danger")
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return redirect(url_for('reservas'))


# ---------- USUARIOS CRUD (ADMIN) ----------
@app.route('/ProyectoMISti/usuarios', methods=['GET', 'POST'])
def usuarios():
    if 'rol' not in session or not is_admin():
        flash("Acceso no autorizado.", "danger")
        return redirect(url_for('login'))

    conexion = conectar()
    cur = conexion.cursor(cursor_factory=RealDictCursor)
    lista = []
    try:
        if request.method == 'POST':
            username = request.form.get('usuario', '').strip()
            clave = request.form.get('clave', '').strip()
            rol = request.form.get('rol', 'cliente').strip()
            nombre = request.form.get('nombre')
            correo = request.form.get('correo')
            telefono = request.form.get('telefono')
            direccion = request.form.get('direccion')

            if not username or not clave:
                flash("Usuario y contraseña son obligatorios.", "danger")
            else:
                cur.execute("SELECT 1 FROM usuarios WHERE usuario=%s", (username,))
                if cur.fetchone():
                    flash("El nombre de usuario ya existe.", "warning")
                else:
                    try:
                        hashed = generate_password_hash(clave)
                        cur.execute(
                            """
                            INSERT INTO usuarios (usuario, clave, rol, nombre, correo, telefono, direccion, fecha_registro)
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
                            """,
                            (username, hashed, rol, nombre, correo, telefono, direccion, datetime.now())
                        )
                        conexion.commit()
                        flash("Usuario creado correctamente ✅", "success")
                    except Exception as e:
                        conexion.rollback()
                        flash(f"❌ Error al crear usuario: {str(e)}", "danger")

        cur.execute("SELECT * FROM usuarios ORDER BY id ASC")
        lista = cur.fetchall()
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return render_template('usuarios.html', usuarios=lista, usuario=session.get('usuario'), rol=session.get('rol'))


@app.route('/ProyectoMISti/usuarios/<int:id>/editar', methods=['GET', 'POST'])
def editar_usuario(id):
    if 'rol' not in session or not is_admin():
        flash("Acceso no autorizado.", "danger")
        return redirect(url_for('login'))

    conexion = conectar()
    cur = conexion.cursor(cursor_factory=RealDictCursor)
    u = None
    try:
        if request.method == 'POST':
            username = request.form.get('usuario', '').strip()
            clave = request.form.get('clave', '').strip()
            rol = request.form.get('rol', 'cliente').strip()
            nombre = request.form.get('nombre')
            correo = request.form.get('correo')
            telefono = request.form.get('telefono')
            direccion = request.form.get('direccion')

            try:
                if clave:
                    hashed = generate_password_hash(clave)
                    cur.execute(
                        """
                        UPDATE usuarios
                        SET usuario=%s, clave=%s, rol=%s, nombre=%s, correo=%s, telefono=%s, direccion=%s
                        WHERE id=%s
                        """,
                        (username, hashed, rol, nombre, correo, telefono, direccion, id)
                    )
                else:
                    cur.execute(
                        """
                        UPDATE usuarios
                        SET usuario=%s, rol=%s, nombre=%s, correo=%s, telefono=%s, direccion=%s
                        WHERE id=%s
                        """,
                        (username, rol, nombre, correo, telefono, direccion, id)
                    )
                conexion.commit()
                flash("Usuario actualizado correctamente ✅", "success")
                return redirect(url_for('usuarios'))
            except Exception as e:
                conexion.rollback()
                flash(f"❌ Error al actualizar usuario: {str(e)}", "danger")

        cur.execute("SELECT * FROM usuarios WHERE id=%s", (id,))
        u = cur.fetchone()
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    if not u:
        abort(404)

    return render_template('editar_usuario.html', u=u, usuario=session.get('usuario'), rol=session.get('rol'))


@app.route('/ProyectoMISti/usuarios/<int:id>/eliminar', methods=['POST'])
def eliminar_usuario(id):
    if 'rol' not in session or not is_admin():
        flash("Acceso no autorizado.", "danger")
        return redirect(url_for('login'))

    if session.get('usuario_id') == id:
        flash("⚠️ No puedes eliminar tu propio usuario de sesión.", "warning")
        return redirect(url_for('usuarios'))

    conexion = conectar()
    cur = conexion.cursor(cursor_factory=RealDictCursor)
    try:
        cur.execute("SELECT id FROM usuarios WHERE id=%s", (id,))
        if not cur.fetchone():
            flash("❌ Usuario no encontrado.", "danger")
        else:
            cur.execute("DELETE FROM usuarios WHERE id=%s", (id,))
            conexion.commit()
            flash("Usuario eliminado correctamente ✅", "success")
    except Exception as e:
        conexion.rollback()
        flash(f"❌ Error al eliminar usuario: {str(e)}", "danger")
    finally:
        try:
            cur.close()
        except Exception:
            pass
        desconectar(conexion)

    return redirect(url_for('usuarios'))


# ---------- RUN ----------
if __name__ == '__main__':
    app.run(debug=True)
