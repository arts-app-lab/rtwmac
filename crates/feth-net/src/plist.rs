//! Plain-Rust mirror of CoreFoundation property lists, so the SystemConfiguration logic
//! in `service.rs` can be written (and unit-tested) without touching CF objects.

use std::collections::BTreeMap;

use core_foundation::array::CFArray;
use core_foundation::base::{CFType, TCFType};
use core_foundation::boolean::CFBoolean;
use core_foundation::data::CFData;
use core_foundation::dictionary::CFDictionary;
use core_foundation::number::CFNumber;
use core_foundation::string::CFString;
use core_foundation_sys::base::CFTypeRef;

#[derive(Clone, Debug, PartialEq)]
pub enum Plist {
    String(String),
    Int(i64),
    Real(f64),
    Bool(bool),
    Data(Vec<u8>),
    Array(Vec<Plist>),
    Dict(BTreeMap<String, Plist>),
    /// A CF type we do not model (e.g. CFDate). Never written back.
    Other,
}

pub type Dict = BTreeMap<String, Plist>;

impl Plist {
    pub fn str(s: impl Into<String>) -> Plist {
        Plist::String(s.into())
    }
    pub fn as_str(&self) -> Option<&str> {
        if let Plist::String(s) = self { Some(s) } else { None }
    }
    pub fn as_dict(&self) -> Option<&Dict> {
        if let Plist::Dict(d) = self { Some(d) } else { None }
    }
    pub fn as_array(&self) -> Option<&[Plist]> {
        if let Plist::Array(a) = self { Some(a) } else { None }
    }
    /// `self[k1][k2]...` through nested dictionaries.
    pub fn at(&self, path: &[&str]) -> Option<&Plist> {
        let mut cur = self;
        for k in path {
            cur = cur.as_dict()?.get(*k)?;
        }
        Some(cur)
    }
    pub fn str_at(&self, path: &[&str]) -> Option<&str> {
        self.at(path)?.as_str()
    }
    pub fn strings(&self) -> Vec<String> {
        self.as_array().unwrap_or(&[]).iter().filter_map(|p| p.as_str().map(str::to_owned)).collect()
    }

    /// Converts a CF property list. Unknown types become `Other`.
    pub fn from_cf(v: &CFType) -> Plist {
        if let Some(s) = v.downcast::<CFString>() {
            return Plist::String(s.to_string());
        }
        if let Some(b) = v.downcast::<CFBoolean>() {
            return Plist::Bool(b.into());
        }
        if let Some(n) = v.downcast::<CFNumber>() {
            // SAFETY: valid CFNumber.
            let float = unsafe { core_foundation_sys::number::CFNumberIsFloatType(n.as_concrete_TypeRef()) } != 0;
            return if float {
                n.to_f64().map(Plist::Real).unwrap_or(Plist::Other)
            } else {
                n.to_i64().map(Plist::Int).unwrap_or(Plist::Other)
            };
        }
        if let Some(d) = v.downcast::<CFData>() {
            return Plist::Data(d.bytes().to_vec());
        }
        if let Some(a) = v.downcast::<CFArray>() {
            let items = a
                .get_all_values()
                .into_iter()
                // SAFETY: array elements are valid CF objects owned by the array.
                .map(|p| Plist::from_cf(&unsafe { CFType::wrap_under_get_rule(p as CFTypeRef) }))
                .collect();
            return Plist::Array(items);
        }
        if let Some(d) = v.downcast::<CFDictionary>() {
            let (ks, vs) = d.get_keys_and_values();
            let mut out = Dict::new();
            for (k, v) in ks.into_iter().zip(vs) {
                // SAFETY: keys/values are valid CF objects owned by the dictionary.
                let k = unsafe { CFType::wrap_under_get_rule(k as CFTypeRef) };
                let v = unsafe { CFType::wrap_under_get_rule(v as CFTypeRef) };
                if let Some(k) = k.downcast::<CFString>() {
                    out.insert(k.to_string(), Plist::from_cf(&v));
                }
            }
            return Plist::Dict(out);
        }
        Plist::Other
    }

    /// Converts to a CF property list; `None` if it contains `Other`.
    pub fn to_cf(&self) -> Option<CFType> {
        Some(match self {
            Plist::String(s) => CFString::new(s).into_CFType(),
            Plist::Int(i) => CFNumber::from(*i).into_CFType(),
            Plist::Real(f) => CFNumber::from(*f).into_CFType(),
            Plist::Bool(b) => CFBoolean::from(*b).into_CFType(),
            Plist::Data(d) => CFData::from_buffer(d).into_CFType(),
            Plist::Array(a) => {
                let items = a.iter().map(Plist::to_cf).collect::<Option<Vec<_>>>()?;
                CFArray::from_CFTypes(&items).into_CFType()
            }
            Plist::Dict(d) => {
                let pairs = d
                    .iter()
                    .map(|(k, v)| Some((CFString::new(k), v.to_cf()?)))
                    .collect::<Option<Vec<_>>>()?;
                CFDictionary::from_CFType_pairs(&pairs).into_CFType()
            }
            Plist::Other => return None,
        })
    }
}

/// `dict! { "k" => v, ... }` -> `Plist::Dict`.
macro_rules! dict {
    ($($k:expr => $v:expr),* $(,)?) => {{
        #[allow(unused_mut)]
        let mut d = $crate::plist::Dict::new();
        $( d.insert(String::from($k), $v); )*
        $crate::plist::Plist::Dict(d)
    }};
}
pub(crate) use dict;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cf_roundtrip() {
        let p = dict! {
            "s" => Plist::str("x"),
            "i" => Plist::Int(-3),
            "r" => Plist::Real(1.5),
            "b" => Plist::Bool(true),
            "d" => Plist::Data(vec![1, 2, 3]),
            "a" => Plist::Array(vec![Plist::str("a"), Plist::Int(1)]),
            "n" => dict! { "deep" => Plist::Array(vec![]) },
        };
        let cf = p.to_cf().unwrap();
        assert_eq!(Plist::from_cf(&cf), p);
        assert_eq!(p.str_at(&["s"]), Some("x"));
        assert!(Plist::Array(vec![Plist::Other]).to_cf().is_none());
    }
}
