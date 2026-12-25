use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;
use std::{borrow::Cow, fmt};

// Single-pass streaming RFC 6901 JSON Pointer lookup over raw bytes: validates the
// complete JSON document while skipping non-matching branches via `IgnoredAny` and
// avoiding per-key `String` allocations or repeated subtree re-parsing.
pub fn value_at<'a>(bytes: &'a [u8], pointer: &str) -> Option<&'a RawValue> {
    if pointer.len() > 1024 || (!pointer.is_empty() && !pointer.starts_with('/')) {
        return None;
    }
    if pointer.is_empty() {
        return serde_json::from_slice::<&RawValue>(bytes).ok();
    }
    let mut components: [Cow<'_, str>; 32] = [const { Cow::Borrowed("") }; 32];
    let mut len = 0usize;
    for component in pointer[1..].split('/') {
        if len >= 32 {
            return None;
        }
        if memchr::memchr(b'~', component.as_bytes()).is_none() {
            components[len] = Cow::Borrowed(component);
        } else {
            let mut key = String::with_capacity(component.len());
            let mut chars = component.chars();
            while let Some(c) = chars.next() {
                key.push(if c == '~' {
                    match chars.next()? {
                        '0' => '~',
                        '1' => '/',
                        _ => return None,
                    }
                } else {
                    c
                });
            }
            components[len] = Cow::Owned(key);
        }
        len += 1;
    }
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let found = PointerSeed(&components[..len])
        .deserialize(&mut deserializer)
        .ok()?;
    deserializer.end().ok()?;
    found
}

fn array_index(key: &str) -> Option<usize> {
    if (key == "0" || (!key.is_empty() && !key.starts_with('0')))
        && key.bytes().all(|b| b.is_ascii_digit())
    {
        return key.parse().ok();
    }
    None
}

struct CowKey<'de>(Cow<'de, str>);
impl<'de> de::Deserialize<'de> for CowKey<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct KeyVisitor;
        impl<'de> Visitor<'de> for KeyVisitor {
            type Value = CowKey<'de>;
            fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
                f.write_str("a JSON object key")
            }
            fn visit_borrowed_str<E: de::Error>(self, v: &'de str) -> Result<Self::Value, E> {
                Ok(CowKey(Cow::Borrowed(v)))
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
                Ok(CowKey(Cow::Owned(v.to_owned())))
            }
            fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
                Ok(CowKey(Cow::Owned(v)))
            }
        }
        deserializer.deserialize_str(KeyVisitor)
    }
}

struct PointerSeed<'p, 's>(&'p [Cow<'s, str>]);

impl<'de> DeserializeSeed<'de> for PointerSeed<'_, '_> {
    type Value = Option<&'de RawValue>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        if self.0.is_empty() {
            return <&'de RawValue as de::Deserialize<'de>>::deserialize(deserializer).map(Some);
        }
        deserializer.deserialize_any(PointerVisitor(self.0))
    }
}

struct PointerVisitor<'p, 's>(&'p [Cow<'s, str>]);

impl<'de> Visitor<'de> for PointerVisitor<'_, '_> {
    type Value = Option<&'de RawValue>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("any valid JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_str<E: de::Error>(self, _: &str) -> Result<Self::Value, E> {
        Ok(None)
    }
    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let target = self.0[0].as_ref();
        let rest = &self.0[1..];
        let mut selected = None;
        while let Some(CowKey(key)) = map.next_key::<CowKey<'de>>()? {
            if key.as_ref() == target {
                selected = map.next_value_seed(PointerSeed(rest))?;
            } else {
                let _ = map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(selected)
    }

    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Self::Value, S::Error> {
        let target = array_index(self.0[0].as_ref());
        let rest = &self.0[1..];
        let mut index = 0usize;
        let mut selected = None;
        while let Some(found) = if target == Some(index) {
            seq.next_element_seed(PointerSeed(rest))?
        } else {
            seq.next_element::<IgnoredAny>()?.map(|_| None)
        } {
            if target == Some(index) {
                selected = found;
            }
            index += 1;
        }
        Ok(selected)
    }
}
