# Revisión de conformidad KMIP — KMIPKit `release/1.0.0-review` (f19bdd6)

Alcance: núcleo Rust (ttlv, protocol, client, ffi) y bindings C, Java y Python, revisados contra
OASIS KMIP 2.0 (OS), 2.1 (OS) y 3.0 (Working Draft, 13-jul-2026). Revisión de solo lectura; no se
modificó el repositorio. Base normativa extraída de las especificaciones incluidas en el repo y
verificada byte a byte contra docs.oasis-open.org (2.0 y 3.0 son idénticas; la 2.1 solo difiere en el
ofuscado de emails de Cloudflare).

Informes detallados por área (con `ruta:línea` y referencias a tablas del estándar):
[rust-protocol-A](reports/rust-protocol-A.md) · [rust-protocol-B](reports/rust-protocol-B.md) ·
[rust-client](reports/rust-client.md) · [c-binding](reports/c-binding.md) ·
[java-binding](reports/java-binding.md) · [python-binding](reports/python-binding.md).
Base normativa: `verification/conformance/oasis/` (especificaciones OASIS fijadas).

## 1. Veredicto

| Pregunta | Respuesta |
|---|---|
| ¿Cubre todas las operaciones C2S? | **Sí a nivel de ruta**: las 51 (2.0), 57 (2.1) y 64 (3.0) tienen un constructor de request en Rust, C, Java y Python, con los códigos de operación correctos en el cable y gating por versión correcto. |
| ¿Cubre todas las operaciones S2C? | **Sí a nivel de ruta** (Discover Versions, Notify, Put, Query, Set Endpoint Role), pero la respuesta S2C de Query es incompleta y está mal estructurada. |
| ¿Cumple todo con la definición del estándar? | **No.** 2.0/2.1 tienen pocas desviaciones (salvo interoperabilidad de Query, Query Async Requests y PKCS#11). **KMIP 3.0 no es conforme**: el modelo de `Unique Identifier` de 3.0 no está implementado y varias operaciones no pueden construir requests válidas ni parsear respuestas conformes. |
| ¿Todas las requests se construyen con un API de alto nivel fluido? | **No.** Rust: 45/64 operaciones con builder fluido. C, Java y Python: 34/64. El resto solo tiene constructores tipados de bajo nivel, y en C, Java y Python faltan campos de 3.0 que el núcleo sí soporta. |
| ¿Documentación coherente? | **No.** El README dice "all 59 C2S and S2C operations" (3.0 tiene 64 + 5), y los ejemplos rápidos de los README de C, Java y Python no compilan o no funcionan. |

## 2. Lo que está bien (verificado)

- **Tags TTLV:** las 339 (2.0), 356 (2.1) y 404 (3.0) están presentes con el valor correcto. Única diferencia de nombre: "Derivation Object Link", que la librería llama "Derivation Base Object Link".
- **Enumeraciones §11:** las tablas generadas son correctas en las tres versiones y en los cuatro lenguajes (comprobación por script en C; parcial en Java). Excepciones en §4.
- **Estructura de mensaje:** en 3.0 se omiten correctamente Batch Count, Batch Order Option y Unique Batch Item ID, y Ephemeral se tipa como Boolean en 2.x y como Enumeration en 3.0.
- **Gating de operaciones:** las operaciones de 2.1 (Ping, Process, Set Defaults, Set/Get Constraints, Query Async Requests) se bloquean en 2.0, y las 7 de 3.0 se bloquean en 2.x.
- **ID Placeholder en 2.x:** la semántica en batch está implementada.
- **JSON/XML:** nombres, formatos hex y máscaras siguen Profiles §5.4.1/§5.5.1.
- **Tests:** `cargo test -p kmipkit-ttlv -p kmipkit-protocol` pasa en verde (1458 tests en el principal). No cubren las desviaciones listadas abajo.

## 3. Hallazgos críticos / altos (causa raíz, deduplicados)

| ID | Sev. | Versión | Hallazgo | Evidencia principal |
|---|---|---|---|---|
| K-01 | **Crítica** | 3.0 | **El modelo de `Unique Identifier` de 3.0 no está implementado.** 3.0 (§4.68) codifica el UID como *Enumeration, Integer o Identifier* y añade los tipos *Reference* y *Name Reference* (Item Type 0x0C–0x0E); Text String desaparece. Efectos: (a) muchos parsers de respuesta rechazan el tipo *Identifier*: Locate, MAC, MAC Verify, Sign, Signature Verify, Join Split Key, Modify/Set Attribute, Get, Export, Import, Derive Key, Create Split Key y Notify S2C; (b) Encrypt/Decrypt pueden codificar *Identifier*, pero su propio validador lo rechaza; (c) no existen las variantes Reference/Name Reference; (d) el catálogo de tipos de atributo es solo 2.1, así que fallan las respuestas Get Attributes 3.0. Los vectores oficiales 3.0 (p. ej. `BL-M-4-30.xml`) usan *Identifier*. | `crates/kmipkit-protocol/src/encrypt.rs:473-480, 520-523`; informes A-02/A-04/A-05, B-01/B-03 |
| K-02 | **Alta** | 3.0 | **El `Unique Identifier` obligatorio en 3.0 no se exige** en ~25 operaciones (Activate, Get, Encrypt, Destroy, …). Si se omite, se envía sin él en lugar del valor enumerado `ID Placeholder`. El trait `VersionedCodec` existe pero nadie lo implementa. | informes A-01, B-04, rust-client §2 |
| K-03 | **Alta** | 2.x y 3.0 | **Las operaciones de atributos solo aceptan UID de texto** (Add/Adjust/Delete/Modify/Set Attribute, Get Attributes, Get Attribute List): no se puede usar `ID Placeholder` ni el índice entero, lo que impide encadenar en batch. En 3.0 no se puede construir una request conforme (p. ej. `BL-M-10-30.xml`). Se repite en los 4 lenguajes. | informes A-03, B-02, C-08, Java F-08, Python |
| K-04 | **Alta** | 3.0 | **Re-key Key Pair envía `Private Key Unique Identifier` (0x420066), y además opcional;** 3.0 exige `Unique Identifier` (0x420094). Afecta a todos los lenguajes. | `crates/kmipkit-protocol/src/rekey_key_pair.rs:17,138-141` |
| K-05 | **Alta** | 2.0/2.1 | **Query rechaza toda respuesta no vacía sin Protection Storage Masks.** La tabla del estándar lo marca como obligatorio, pero los 12 vectores oficiales Query 2.0/2.1 lo omiten (p. ej. `QS-M-1-21.xml`). Es una interpretación literal que rompe la interoperabilidad; se recomienda tolerarlo. | informe B-06 |
| K-06 | **Alta** | 2.1/3.0 | **Query Asynchronous Requests parsea `Submission Date` como Date-Time;** el estándar (§7.2) dice *Date Time Extended*, así que toda respuesta conforme falla. | `crates/kmipkit-protocol/src/query_async_requests.rs:233-235` |
| K-07 | **Alta** | 2.x/3.0 | **PKCS#11:** Function, Input/Output Parameters, Interface y Return Code se envuelven en Structures. Los vectores oficiales `PKCS11-M-1-21/-30` usan valores planos, por lo que las requests no coinciden y las respuestas oficiales se rechazan. Las tablas §7.26–7.30 son ambiguas: revisar contra los vectores. | informe B-08 |
| K-08 | **Alta** | todas | **Enums públicos de Rust escritos a mano incorrectos** (`enums.rs`): `OperationCode` no tiene PKCS#11 (0x33) ni Create User, Create Credential y Deactivate (0x3E–0x40), y define `KemEncrypt=0x3C`/`KemDecrypt=0x3D`, que en 3.0 son Create Group/Obliterate. `KemAlgorithmCode` añade 0x04–0x06 no normativos. `ObjectTypeCode` no tiene los tipos de credencial 0x0D–0x10 y mantiene Template (reservado en 3.0). `EphemeralMode` usa los nombres No/Immediate/RetainOnFailure en vez de Data/Empty/Unique Identifier, y el error se propaga a Java y Python. No afecta al cable (este usa constantes generadas), pero sí al API pública. | `crates/kmipkit-protocol/src/enums.rs:472-674, 776-857` |
| K-09 | **Alta** | docs | **Los ejemplos rápidos de los README de C (8 identificadores inexistentes), Java (no compila) y Python (imports, clases y métodos inexistentes) están rotos.** `fluent.pyi` está desactualizado: le faltan 13 builders y tiene tipos de retorno erróneos. | informes C-01, Java F-21, Python PY |

## 4. Hallazgos medios (resumen)

**Campos y operaciones**
- **Campos de 3.0 sin exponer en C, Java y Python** (Rust sí los tiene): `Seed` en Create Key Pair y `Object Class Mask` en Locate. Bajo 3.0, Locate queda sin filtro de clase porque `Object Group Member` se rechaza.
- **Discover Versions:** C, Java y Python no pueden enviar la lista de Protocol Version. En Rust no se puede enviar la request vacía, y el parser valida la respuesta contra una oferta fija de 2.1.
- **Cryptographic Parameters 3.0:** faltan Internal, External Mu y Random, e incluye Seed, que no pertenece a la estructura. Key Wrapping Specification en 3.0 sigue las reglas de 2.x.
- **Create Key Pair 3.0:** rechaza longitudes de clave distintas para pares ML-KEM, ML-DSA y SLH-DSA, que la Tabla 285 permite.
- **Create Split Key:** trata los resultados Pending/Undone como éxito y luego los da por malformados.
- **Certify:** rechaza una request sin UID ni CSR, que según el estándar significa "usa el ID Placeholder".
- **Set Endpoint Role (C2S y S2C):** añade un campo `Vendor Identification` que el estándar no define.
- **Batch:** no se puede fijar `Ephemeral` en ninguna versión ni lenguaje. Tampoco se pueden fijar Maximum Response Size, Server Correlation Value ni Attestation Type. Attestation Capable Indicator se envía siempre como True (pendiente de confirmar si es intencionado).

**S2C**
- La respuesta S2C de Query coloca Vendor Identification dentro de Server Information, en vez de en el nivel superior, y no permite informar la mayoría de campos.
- El dispatcher S2C ignora Batch Error Continuation Option.
- Notify descarta las Attribute References en forma de enumeración.

**JSON/XML y validación**
- Los decodificadores JSON/XML rechazan Attribute Reference expresado como nombre de tag (p. ej. `"ActivationDate"`), que es la forma que usan los vectores OASIS.
- El validador genérico tipa Attribute Reference solo como Enumeration.

**Bindings**
- **C:** las entradas complejas (Attributes, Cryptographic Parameters, Key Wrapping Specification) se construyen a mano como TTLV. La documentación de propiedad de memoria cita funciones `_free()` y `kmipkit_last_error_get_v1` que no existen. La semántica de propiedad de `revocation_reason` es incoherente. El test `fluent_kmip30_consumer.c` no se compila ni se ejecuta. Los sufijos de versión de ABI (`_v1`…`_v6`) son inconsistentes.
- **C y Java:** la versión de protocolo solo se elige por cliente; no hay override por batch o request como en Rust.
- **Enumeraciones:** falta el valor 3.0 `Unique Identifier = Re-Provision (0x12)` en el núcleo y en los tres bindings. Falta la enumeración 3.0 *Ephemeral* en los valores generados. Las operaciones 3.0 no tienen nombre en `KmipValues.Operation` (Java) ni en las clases `Operation`/`ObjectType` de Python, donde solo existen como constantes planas `V3_0_*`.

## 5. Hallazgos bajos (resumen)

- **Gating por versión incompleto:**
  - Query `Object Groups` (solo 2.1) se acepta bajo 3.0.
  - Revoke exige `Revocation Reason`, que en 3.0 es opcional.
  - Bajo 3.0, Batch Order Option se codifica y solo lo rechaza después la validación de mensaje.
- **Parsing y validación:**
  - Parsers de respuesta demasiado estrictos ante campos extra o de extensión.
  - Validaciones de Derive Key y Delete Attribute demasiado estrictas o laxas.
- **JSON/XML:**
  - JSON exige zona horaria (opcional según Profiles).
  - XML rechaza fracciones de segundo.
- **Cliente:**
  - El path dedicado de Poll/Cancel/Process no envía Authentication.
  - Dos símbolos exportados por la FFI no están declarados en ningún header de C.

## 6. Matriz de cobertura por lenguaje (C2S, lista 3.0 = 64 operaciones)

| | Rust | C | Java | Python |
|---|---|---|---|---|
| Construir request (cualquier nivel) | 64/64 | 64/64 | 64/64 | 64/64 |
| Builder fluido / alto nivel | **45** | **34** | **34** | **34** |
| Solo constructor tipado (bajo nivel) | 19 | 30 | 30 | 30 |
| Respuesta tipada completa | mayoría; QAR como TTLV genérico | 5 operaciones solo como TTLV crudo, 4 parciales | 60 en el resultado de batch; Poll/QAR como TTLV | similar a Java |
| Campos 3.0 (Seed, Object Class Mask) | sí | **no** | **no** | **no** |
| S2C (5 operaciones) | sí (Query incompleto) | sí | sí (Query incompleto) | sí (Query incompleto) |

Operaciones sin builder fluido en ningún lenguaje: Cancel, Certify, Delegated Login, Export, Import, Interop, Join Split Key, Log, Login, Logout, PKCS#11, Poll, Process, Query Asynchronous Requests, Re-Provision, Set Constraints, Set Defaults, Set Endpoint Role y Validate. C, Java y Python tampoco tienen builder para Query, Check, Obtain Lease, Modify/Adjust Attribute, Derive Key, Get Constraints, Get Usage Allocation y RNG Retrieve/Seed, que Rust sí ofrece.

Problemas de ergonomía comunes:
- Protection Storage Masks se pasan como `Structure` cruda, y Create Key Pair no tiene setter para ellas.
- Re-key y Re-certify reciben los atributos como `Structure`.
- Los argumentos obligatorios van unas veces en el constructor y otras en setters.
- En Rust, `validate()` de los builders 3.0 siempre devuelve OK.
- La fachada `kmipkit` no reexporta los builders, `FluentBuildError` ni `WireEncoding`.

## 7. Recomendaciones priorizadas

1. **Implementar el modelo UID de 3.0 (K-01, K-02, K-03).** Pasos:
   - variantes Identifier/Reference/Name Reference, aceptadas en todos los validadores y parsers;
   - conversión automática de UID omitido → `ID Placeholder` (o error) cuando la versión es 3.0;
   - `UniqueIdentifier` tipado en las operaciones de atributos;
   - catálogo de tipos de atributo por versión.
2. **Corregir Re-key Key Pair 3.0 (K-04)**, el tipo de `Submission Date` (K-06), y **validar Query y PKCS#11 contra los vectores oficiales (K-05, K-07)**. Añadir como tests de regresión los vectores OASIS 2.0/2.1/3.0 que ya están en `verification/interop/shared/catalog/oasis`.
3. **Corregir los enums públicos de Rust (K-08)**, idealmente generándolos desde el catálogo; añadir `Re-Provision (0x12)` y la enumeración Ephemeral.
4. **Exponer en C, Java y Python** Seed, Object Class Mask, la lista de versiones de Discover Versions, Ephemeral y los campos de cabecera.
5. **Completar el API fluido** para las 19 operaciones que no lo tienen en ningún lenguaje e igualar C, Java y Python con Rust. Ofrecer builders tipados para Protection Storage Masks, Attributes y Cryptographic Parameters en C.
6. **Arreglar README y stubs (K-09)** y corregir la afirmación "59 operations" del README.
