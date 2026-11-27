# N1 — autorizar antes de abrir fuentes del Knowledge Graph

## Causa reproducida

La firma de autorización del filesystem en `query._context()` evaluaba
`file_visibility_sql()` para todos los documentos activos antes de filtrar las
raíces, exclusiones y proyectos vigentes. En Windows esa validación abre un
handle real y lee contenido para verificar su hash. El filtro posterior podía
ocultar la respuesta y aun así haber leído un archivo desautorizado.

Los descriptores y algunos lectores compartidos combinaban autorización y
validación nativa con `AND`/`OR`. Su orden textual no es una barrera de seguridad
en SQLite, especialmente en expresiones `SELECT` y subconsultas correlacionadas.
La reproducción inicial tuvo 11 fallos de 13 pruebas instrumentadas, sin errores
de ejecución: el problema era acceso real a fuentes, no solo resultados visibles.

## Corrección

1. Seleccionar candidatos de los metadatos ya indexados.
2. Evaluar autoridad actual de fuente, raíz y proyecto, más las políticas de
   directorios, nombres, extensiones y contextos excluidos, sin resolver rutas.
3. Usar `CASE` anidados de evaluación diferida antes de cualquier acceso nativo.
   Una fila revocada devuelve cero sin abrir su archivo.
4. Solo para candidatos autorizados, comprobar contención nativa del proyecto,
   reparse points, identidad de directorios y archivo, hardlinks, permisos y hash.
5. Invalidar fichas derivadas desde los metadatos de entradas excluidas, antes
   de leer esas entradas o la ficha que contiene sus citas.

La comprobación lexical es exclusivamente una preselección: no sustituye la
validación nativa. Las funciones de apertura, verificación de identidad y lectura
acotada de H1 permanecen intactas. La contención nativa de memorias asociadas a
proyectos se conserva como una fase posterior a la autorización de metadatos.

La misma barrera se usa en la firma de filesystem, los descriptores, las páginas,
vecinos/expansión, filtros, cobertura y contadores del grafo. Los predicados
compartidos protegen también estadísticas, historial, búsqueda, decisiones y
Coding Memory. El inventario de Audit protege su apertura de metadatos con
`CASE` en vez de depender del orden de `AND`.

Cada consulta obtiene su configuración vigente. La firma incluye políticas,
raíces y resultados de validación actuales. La prueba limpia preexistente sigue
siendo un digest acotado, nunca una caché persistente de permisos. Una consulta
caliente vuelve a aplicar los controles. No cambia ningún esquema, ID, endpoint,
campo de respuesta o contrato con el frontend; no requiere reconstruir el índice.

## Pruebas instrumentadas

`tests/test_graph_read_authorization.py` envuelve el abridor nativo real y el
`read()` del stream. Cuenta intentos de apertura, llamadas de lectura y bytes
consumidos por ruta. No reemplaza la lectura con una respuesta falsa. El criterio
para cada archivo revocado es **0 aperturas, 0 lecturas y 0 bytes**; un documento
autorizado actúa como control positivo y sigue devolviéndose con lecturas reales.

Los 26 casos cubren exclusión por nombre/directorio/extensión/contexto, fuente
deshabilitada, raíces sustituidas, proyecto excluido o ausente, estado retirado,
entradas y fichas derivadas, caché caliente, vecinos autorizados/revocados,
expansión de entidad, filtros públicos, cursores y paginación, estadísticas,
historial, sincronización explícita, predicados como expresiones `SELECT` y HTTP
real de loopback. Incluyen reautorización, junction NTFS de proyecto, hashes
invariables de fuentes/DB temporal, `integrity_check` y `foreign_key_check`.

Todos los datos y SQLite son sintéticos bajo `tests/.test-temp`. La regresión H1
incluye hardlinks reales, junction NTFS, revocación real de permisos de lectura
en fixtures y cambios de identidad/contenido con caché caliente. La capacidad
de crear symlinks nativos puede no estar disponible; una omisión por ese motivo
no equivale a aprobar ese caso físico. Se conserva la prueba de identidad
symlink simulada, identificada como tal.

```powershell
python -B -m unittest tests.test_graph_read_authorization tests.test_file_authorization tests.test_source_authorization tests.test_graph_snapshot_reuse tests.test_knowledge_graph tests.test_attack_graph -v
python -B -m unittest discover -s tests -v
node --test tests/test_graph_filter.mjs tests/test_knowledge_ui.mjs tests/test_cyber_ui.mjs
```

Validación final, 27 de noviembre de 2026: suite Python completa, 1121 casos
ejecutados, 1120 aprobados, cero fallos/errores y una omisión del symlink nativo
por capacidad no disponible. Los 26 casos N1 pasaron, incluido HTTP de loopback
y junction NTFS real. Las tres suites JavaScript sumaron 52/52 aprobaciones.
El foco final de autorización/H1/recuperación/snapshot tuvo 86 ejecuciones,
85 aprobadas y la misma omisión. Las matrices usaron el mismo código antes y
después (152 archivos, SHA256 agregado
`48c54c71cdd02e67da4d28dc1c7701b81da2fea40a679a75486f759fda5bddcc`).
La suite completa abrió 6124 conexiones SQLite dentro del límite de fixtures;
un audit hook rechazó las conexiones fuera de ese límite en el proceso de
pruebas. Los subprocesos existentes usan configuraciones sintéticas explícitas;
el hook es una defensa adicional, no un sandbox del sistema operativo.

## N2 — coste medido, optimización global aplazada

Medición limitada en Windows/Python 3.14.7/SQLite 3.53.1, con 71 documentos
sintéticos (64 notas adicionales) y página de 50 documentos. Cuenta aperturas
nativas reales y bytes, no solo evaluaciones SQL o notas devueltas:

| Estado | Aperturas / lecturas | Fuentes únicas | Bytes | Segundos |
| --- | ---: | ---: | ---: | ---: |
| Limpio, frío | 145 | 71 | 160931 | 0.330 |
| Limpio, caliente | 72 | 71 | 80451 | 0.170 |
| Un archivo excluido, proyección sucia | 215 | 70 | 239437 | 0.492 |
| Repetición de esa proyección sucia | 215 | 70 | 239437 | 0.562 |

El archivo excluido tuvo cero aperturas/lecturas/bytes en ambas mediciones
sucias; el resto de las lecturas fue de fuentes autorizadas. SQLite temporal
pasó integridad y claves foráneas. Son mediciones del fixture y host, con otras
pruebas concurrentes, no cifras del índice operativo, un benchmark aislado ni SLA.

Permanece un coste global de validación, incluso para filtros públicos. Una
proyección sucia puede recalcular descriptores en varias selecciones internas.
Reducirlo de forma general exige separar/reutilizar validaciones por operación
sin convertirlas en permisos obsoletos ni ocultar cambios nativos. Esa revisión
arquitectónica N2 queda fuera de N1. No se añade una caché de aprobaciones ni se
suprimen verificaciones de contenido para mejorar artificialmente los tiempos.

## Despliegue y límites

Aplicar el código y reiniciar el proceso local para cargar los predicados nuevos.
La revocación se aplica en la siguiente consulta con configuración vigente; no
requiere reindexar ni modificar documentos originales o restaurar SQLite. No se
ha ejecutado recuperación, migración ni reindexación operativa en esta corrección.

El snapshot es de configuración por operación, no una transacción atómica del
filesystem completo. No cancela retroactivamente una lectura ya autorizada que
esté en vuelo cuando cambie la configuración. Los controles nativos existentes
siguen cerrando cambios de identidad, enlaces y contenido durante su lectura.
Un atacante que controle el proceso o SQLite no queda cubierto por esta barrera.
La retirada de permisos no purga automáticamente los datos ya indexados del disco.
