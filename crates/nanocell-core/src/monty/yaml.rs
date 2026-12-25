//! Native Rust YAML 1.2 bridge (`_nanocell_yaml`) for Monty backed by `serde_yaml_ng`.
//!
//! Shared across direct Monty Python and Bash `python3`/`python` (via the in-process bridge) so
//! both entry points produce identical YAML parsing/serialization results.

use monty_types::{
    ExcType, ExtFunctionResult, MontyException, MontyObject, MontyUuid, ObjectRef,
    unstable::{self as monty_unstable, MontyNode},
};
use serde::Deserialize;

const YAML_BRIDGE_UUID: MontyUuid = MontyUuid::from_u128(0x4e414e4f_43454c4c_59414d4c_4d4f4401);
const MAX_YAML_DEPTH: usize = 128;
const MAX_YAML_NODES: usize = 100_000;

/// Build the native `_nanocell_yaml` host-bridge module exposing `parse_all` and `dump`.
pub fn build_native_py_yaml_bridge_module() -> ExtFunctionResult {
    let m = MontyObject::module(
        "_nanocell_yaml",
        YAML_BRIDGE_UUID,
        [
            (
                MontyObject::string("parse_all"),
                MontyObject::function("_nanocell_yaml_parse_all", None),
            ),
            (
                MontyObject::string("dump"),
                MontyObject::function("_nanocell_yaml_dump", None),
            ),
        ],
    );
    m.into()
}

fn yaml_value_to_monty(
    val: &serde_yaml_ng::Value,
    depth: usize,
    remaining: &mut usize,
) -> Result<MontyObject, String> {
    if depth > MAX_YAML_DEPTH {
        return Err(format!("YAML nesting depth exceeded limit ({MAX_YAML_DEPTH})"));
    }
    if *remaining == 0 {
        return Err(format!("YAML node count exceeded limit ({MAX_YAML_NODES})"));
    }
    *remaining -= 1;
    match val {
        serde_yaml_ng::Value::Null => Ok(MontyObject::none()),
        serde_yaml_ng::Value::Bool(b) => Ok(MontyObject::bool(*b)),
        serde_yaml_ng::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(MontyObject::int(i))
            } else if let Some(u) = n.as_u64() {
                if let Ok(i) = i64::try_from(u) {
                    Ok(MontyObject::int(i))
                } else {
                    Ok(MontyObject::float(u as f64))
                }
            } else if let Some(f) = n.as_f64() {
                Ok(MontyObject::float(f))
            } else {
                Ok(MontyObject::none())
            }
        }
        serde_yaml_ng::Value::String(s) => Ok(MontyObject::string(s.clone())),
        serde_yaml_ng::Value::Sequence(seq) => {
            let mut items = Vec::with_capacity(seq.len().min(*remaining));
            for item in seq {
                items.push(yaml_value_to_monty(item, depth + 1, remaining)?);
            }
            Ok(MontyObject::list(items))
        }
        serde_yaml_ng::Value::Mapping(map) => {
            let mut pairs = Vec::with_capacity(map.len().min(*remaining));
            for (k, v) in map {
                let mk = yaml_value_to_monty(k, depth + 1, remaining)?;
                let mv = yaml_value_to_monty(v, depth + 1, remaining)?;
                pairs.push((mk, mv));
            }
            Ok(MontyObject::dict(pairs))
        }
        serde_yaml_ng::Value::Tagged(tagged) => {
            yaml_value_to_monty(&tagged.value, depth + 1, remaining)
        }
    }
}

fn monty_ref_to_yaml(
    obj: ObjectRef<'_>,
    depth: usize,
    remaining: &mut usize,
) -> Result<serde_yaml_ng::Value, String> {
    if depth > MAX_YAML_DEPTH {
        return Err(format!("YAML nesting depth exceeded limit ({MAX_YAML_DEPTH})"));
    }
    if *remaining == 0 {
        return Err(format!("YAML node count exceeded limit ({MAX_YAML_NODES})"));
    }
    *remaining -= 1;
    match obj.type_name() {
        "NoneType" => Ok(serde_yaml_ng::Value::Null),
        "bool" => Ok(serde_yaml_ng::Value::Bool(obj.as_bool().unwrap_or(false))),
        "int" => {
            if let Some(i) = obj.as_int() {
                Ok(serde_yaml_ng::Value::Number(i.into()))
            } else {
                Ok(serde_yaml_ng::Value::String(obj.py_repr()))
            }
        }
        "float" => {
            let f = obj.as_float().unwrap_or(0.0);
            Ok(serde_yaml_ng::Value::Number(serde_yaml_ng::Number::from(f)))
        }
        "str" => Ok(serde_yaml_ng::Value::String(
            obj.as_str().unwrap_or_default().to_string(),
        )),
        "bytes" => {
            if let MontyNode::Bytes(b) = monty_unstable::node(obj) {
                Ok(serde_yaml_ng::Value::String(
                    String::from_utf8_lossy(b).into_owned(),
                ))
            } else {
                Ok(serde_yaml_ng::Value::String(obj.py_repr()))
            }
        }
        "list" | "tuple" | "set" | "frozenset" => {
            let items = obj.items().unwrap_or_default();
            let mut seq = Vec::with_capacity(items.len().min(*remaining));
            for item in items {
                seq.push(monty_ref_to_yaml(item, depth + 1, remaining)?);
            }
            Ok(serde_yaml_ng::Value::Sequence(seq))
        }
        "dict" => {
            let pairs = obj.pairs().unwrap_or_default();
            let mut map = serde_yaml_ng::Mapping::with_capacity(pairs.len().min(*remaining));
            for (k, v) in pairs {
                let yk = monty_ref_to_yaml(k, depth + 1, remaining)?;
                let yv = monty_ref_to_yaml(v, depth + 1, remaining)?;
                map.insert(yk, yv);
            }
            Ok(serde_yaml_ng::Value::Mapping(map))
        }
        _ => Ok(serde_yaml_ng::Value::String(
            obj.as_str()
                .map(str::to_string)
                .unwrap_or_else(|| obj.py_repr()),
        )),
    }
}

/// Execute `_nanocell_yaml_parse_all(text)` -> list of parsed YAML documents.
pub fn execute_py_yaml_parse_all(text: &str) -> ExtFunctionResult {
    let mut docs = Vec::new();
    let mut remaining = MAX_YAML_NODES;
    for doc_de in serde_yaml_ng::Deserializer::from_str(text) {
        let mut val = match serde_yaml_ng::Value::deserialize(doc_de) {
            Ok(v) => v,
            Err(e) => {
                return MontyException::new(ExcType::ValueError, Some(format!("YAMLError: {e}")))
                    .into();
            }
        };
        if let Err(e) = val.apply_merge() {
            return MontyException::new(ExcType::ValueError, Some(format!("YAMLError: {e}")))
                .into();
        }
        match yaml_value_to_monty(&val, 0, &mut remaining) {
            Ok(obj) => docs.push(obj),
            Err(e) => {
                return MontyException::new(ExcType::ValueError, Some(format!("YAMLError: {e}")))
                    .into();
            }
        }
    }
    MontyObject::list(docs).into()
}

/// Execute `_nanocell_yaml_dump(value)` -> YAML string.
pub fn execute_py_yaml_dump(obj: ObjectRef<'_>) -> ExtFunctionResult {
    let mut remaining = MAX_YAML_NODES;
    let val = match monty_ref_to_yaml(obj, 0, &mut remaining) {
        Ok(v) => v,
        Err(e) => {
            return MontyException::new(ExcType::ValueError, Some(format!("YAMLError: {e}")))
                .into();
        }
    };
    match serde_yaml_ng::to_string(&val) {
        Ok(s) => MontyObject::string(s).into(),
        Err(e) => {
            MontyException::new(ExcType::ValueError, Some(format!("YAMLError: {e}"))).into()
        }
    }
}
