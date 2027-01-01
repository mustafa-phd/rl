//! تمثيل وفك ترميز ترويسات `JWT`/`JWS` (`JwtHeader`، `JwtHeaderRef`، و`SafeJwtHeader`).

use super::policy::validate_jwt_header_fields;
use super::{
    DEFAULT_MAX_JWT_HEADER_BYTES, InlineLabel, JwtError, JwtHeaderPolicy,
    MAX_DECODED_JWT_HEADER_BYTES, normalize_jwt_typ, validate_safe_kid,
};
use crate::encoding::{base64url_decode_into, base64url_decoded_len_exact};
use serde::{Deserialize, Serialize};
use stack_buf_primitives::StackScratch;
use std::borrow::Cow;
use std::fmt;

/// محلّل `serde` مخصّص لحقل `crit` يرفض القيمة الصريحة `"crit": null` بفشل مغلق،
/// بينما يحافظ على غياب الحقل كـ `None` عبر `#[serde(default)]` (RFC 7515 §4.1.11).
pub fn deserialize_non_null_crit<'de, D>(deserializer: D) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<String>::deserialize(deserializer).map(Some)
}

/// محلّل `serde` مخصّص لحقول الترويسة النصية الاختيارية (`typ`، `kid`، `jku`، `x5u`)
/// يرفض القيمة الصريحة `null` بفشل مغلق، بينما يحافظ على غياب الحقل كـ `None` عبر `#[serde(default)]`.
pub fn deserialize_non_null_string<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

/// محلّل `serde` مخصّص لحقول الطوابع الزمنية الاختيارية (`nbf`) يرفض القيمة الصريحة `null`
/// بفشل مغلق، بينما يحافظ على غياب الحقل كـ `None` عبر `#[serde(default)]`.
pub fn deserialize_non_null_u64<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    u64::deserialize(deserializer).map(Some)
}

/// ترويسة `JWT`/`JWS` مستعارة مختومة الحقول تُفك على المكدس دون تخصيص كومة على الترويسات الصالحة غير المهروبة.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtHeaderRef<'a> {
    #[serde(borrow, deserialize_with = "deserialize_borrowed_str")]
    alg: Cow<'a, str>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    typ: Option<Cow<'a, str>>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    kid: Option<Cow<'a, str>>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    jku: Option<Cow<'a, str>>,
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_str",
        skip_serializing_if = "Option::is_none"
    )]
    x5u: Option<Cow<'a, str>>,
    /// قائمة معاملات الترويسة الحرجة وفق RFC 7515 §4.1.11 (تُرفض أي قيمة غير مدعومة أو فارغة أو `null`).
    #[serde(
        default,
        borrow,
        deserialize_with = "deserialize_non_null_borrowed_crit",
        skip_serializing_if = "Option::is_none"
    )]
    crit: Option<Vec<Cow<'a, str>>>,
}

impl<'a> JwtHeaderRef<'a> {
    /// ينشئ ترويسة `JWT` مستعارة غير قابلة للتعديل بعد البناء مع رفض `alg` الفارغ أو قائمة `crit` الفارغة.
    pub fn try_new(
        alg: Cow<'a, str>,
        typ: Option<Cow<'a, str>>,
        kid: Option<Cow<'a, str>>,
        jku: Option<Cow<'a, str>>,
        x5u: Option<Cow<'a, str>>,
        crit: Option<Vec<Cow<'a, str>>>,
    ) -> Result<Self, JwtError> {
        if alg.is_empty() {
            return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
                "",
            )));
        }
        if let Some(ref crit_list) = crit
            && crit_list.is_empty()
        {
            return Err(JwtError::UnsupportedCriticalHeader(
                InlineLabel::from_str_trunc("[]"),
            ));
        }
        Ok(Self {
            alg,
            typ,
            kid,
            jku,
            x5u,
            crit,
        })
    }

    /// يعير حقل `alg`.
    pub fn alg(&self) -> &str {
        self.alg.as_ref()
    }

    /// يعير حقل `typ` إن وُجد.
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// يعير حقل `kid` إن وُجد.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }

    /// يعير حقل `jku` إن وُجد.
    pub fn jku(&self) -> Option<&str> {
        self.jku.as_deref()
    }

    /// يعير حقل `x5u` إن وُجد.
    pub fn x5u(&self) -> Option<&str> {
        self.x5u.as_deref()
    }

    /// يعير شريحة معاملات الترويسة الحرجة `crit` إن وُجدت دون تخصيص.
    pub fn crit(&self) -> Option<&[Cow<'a, str>]> {
        self.crit.as_deref()
    }
}

struct BorrowedCowStrVisitor;

impl<'de> serde::de::Visitor<'de> for BorrowedCowStrVisitor {
    type Value = Cow<'de, str>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON string")
    }

    fn visit_borrowed_str<E>(self, v: &'de str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Cow::Borrowed(v))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Cow::Owned(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Cow::Owned(v))
    }
}

pub(super) fn deserialize_borrowed_str<'de, D>(deserializer: D) -> Result<Cow<'de, str>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_str(BorrowedCowStrVisitor)
}

pub(super) fn deserialize_non_null_borrowed_str<'de, D>(
    deserializer: D,
) -> Result<Option<Cow<'de, str>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer
        .deserialize_str(BorrowedCowStrVisitor)
        .map(Some)
}

pub(super) fn deserialize_borrowed_str_seq<'de, A>(
    mut seq: A,
) -> Result<Vec<Cow<'de, str>>, A::Error>
where
    A: serde::de::SeqAccess<'de>,
{
    #[derive(Deserialize)]
    #[serde(transparent)]
    struct BorrowedElem<'a>(
        #[serde(borrow, deserialize_with = "deserialize_borrowed_str")] Cow<'a, str>,
    );

    let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(16));
    while let Some(elem) = seq.next_element::<BorrowedElem<'de>>()? {
        out.push(elem.0);
    }
    Ok(out)
}

struct BorrowedCritVisitor;

impl<'de> serde::de::Visitor<'de> for BorrowedCritVisitor {
    type Value = Vec<Cow<'de, str>>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON array of strings")
    }

    fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
    where
        A: serde::de::SeqAccess<'de>,
    {
        deserialize_borrowed_str_seq(seq)
    }
}

fn deserialize_non_null_borrowed_crit<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<Cow<'de, str>>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    deserializer.deserialize_seq(BorrowedCritVisitor).map(Some)
}

/// ترويسة `JWT`/`JWS` الموحّدة والمحصَّنة ضد `crit: null` والقيم الصريحة `null` والحقول غير المعروفة وروابط `jku`/`x5u`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JwtHeader {
    pub alg: String,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub typ: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub kid: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub jku: Option<String>,
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_string",
        skip_serializing_if = "Option::is_none"
    )]
    pub x5u: Option<String>,
    /// قائمة معاملات الترويسة الحرجة وفق RFC 7515 §4.1.11 (تُرفض أي قيمة غير مدعومة أو فارغة أو `null`).
    #[serde(
        default,
        deserialize_with = "deserialize_non_null_crit",
        skip_serializing_if = "Option::is_none"
    )]
    pub crit: Option<Vec<String>>,
}

/// ترويسة `JWT` مُتحقَّق منها وقت البناء تثبّت الخوارزمية (`"HS256"` أو `"EdDSA"`) وتفحص `kid` عبر
/// [`validate_safe_kid`] وتمنع حقول `jku` و`x5u` و`crit` في إصدارات الإنتاج.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SafeJwtHeader {
    alg: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    typ: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    kid: Option<String>,
}

impl SafeJwtHeader {
    /// ينشئ ترويسة `JWT` آمنة بخوارزمية مثبّتة `"HS256"` دون `jku`/`x5u`/`crit`.
    pub const fn hs256() -> Self {
        Self {
            alg: "HS256",
            typ: None,
            kid: None,
        }
    }

    /// ينشئ ترويسة `JWT` آمنة بخوارزمية مثبّتة `"EdDSA"` دون `jku`/`x5u`/`crit`.
    pub const fn eddsa() -> Self {
        Self {
            alg: "EdDSA",
            typ: None,
            kid: None,
        }
    }

    /// يضبط حقل `typ` (مثل `"JWT"` أو `"at+jwt"` أو `"application/at+jwt"`) بعد التحقق الصارم منه عبر [`normalize_jwt_typ`].
    pub fn with_typ(mut self, typ: impl Into<String>) -> Result<Self, JwtError> {
        let typ = typ.into();
        if normalize_jwt_typ(&typ).is_none() {
            return Err(JwtError::InvalidTokenType {
                expected: InlineLabel::from_str_trunc("valid RFC 7515/9068 typ"),
                actual: Some(InlineLabel::from_str_trunc(&typ)),
            });
        }
        self.typ = Some(typ);
        Ok(self)
    }

    /// يضبط حقل `kid` بعد التحقق الصارم منه عبر [`validate_safe_kid`].
    pub fn with_kid(mut self, kid: impl Into<String>) -> Result<Self, JwtError> {
        let kid = kid.into();
        validate_safe_kid(&kid)?;
        self.kid = Some(kid);
        Ok(self)
    }

    fn validate_fields_inner(
        alg: &str,
        typ: Option<&str>,
        kid: Option<&str>,
        jku: Option<&str>,
        x5u: Option<&str>,
        crit: Option<&[impl AsRef<str>]>,
    ) -> Result<&'static str, JwtError> {
        let policy = JwtHeaderPolicy::with_allowlist(&["HS256", "EdDSA"], None);
        validate_jwt_header_fields(alg, typ, kid, jku, x5u, crit, &policy)?;
        let pinned_alg = match alg {
            "HS256" => "HS256",
            "EdDSA" => "EdDSA",
            other => {
                return Err(JwtError::DisallowedAlgorithm(InlineLabel::from_str_trunc(
                    other,
                )));
            }
        };
        if let Some(typ_val) = typ
            && normalize_jwt_typ(typ_val).is_none()
        {
            return Err(JwtError::InvalidTokenType {
                expected: InlineLabel::from_str_trunc("valid RFC 7515/9068 typ"),
                actual: Some(InlineLabel::from_str_trunc(typ_val)),
            });
        }
        Ok(pinned_alg)
    }

    /// يتحقق بصفر تخصيص كومة من ترويسة مستعارة ([`JwtHeaderRef`]) وفق قواعد [`SafeJwtHeader`]
    /// الصارمة (`alg` ضمن `{"HS256", "EdDSA"}`، ورفض `jku`/`x5u`/`crit`، وفحص `kid` و`typ`).
    pub fn validate_ref(header: &JwtHeaderRef<'_>) -> Result<&'static str, JwtError> {
        Self::validate_fields_inner(
            header.alg(),
            header.typ(),
            header.kid(),
            header.jku(),
            header.x5u(),
            header.crit(),
        )
    }

    /// يتحقق بصفر تخصيص كومة من حقول ترويسة `JWT` مستعارة مباشرةً وفق قواعد [`SafeJwtHeader`]
    /// (بما في ذلك شريحة `crit` مستعارة دون بناء `Vec`).
    pub fn validate_fields(
        alg: &str,
        typ: Option<&str>,
        kid: Option<&str>,
        jku: Option<&str>,
        x5u: Option<&str>,
        crit: Option<&[&str]>,
    ) -> Result<&'static str, JwtError> {
        Self::validate_fields_inner(alg, typ, kid, jku, x5u, crit)
    }

    /// يحوّل [`JwtHeader`] مملوكًا إلى [`SafeJwtHeader`] دون أي استنساخ (`clone`) بعد التحقق من
    /// تثبيت `alg` ضمن `{"HS256", "EdDSA"}` ورفض `jku` و`x5u` و`crit` وفحص أمان `kid` وصلاحية `typ`.
    pub fn try_from_header(header: JwtHeader) -> Result<Self, JwtError> {
        Self::try_from(header)
    }

    /// يعيد الخوارزمية المثبّتة (`"HS256"` أو `"EdDSA"`).
    pub const fn alg(&self) -> &'static str {
        self.alg
    }

    /// يعير حقل `typ` إن وُجد.
    pub fn typ(&self) -> Option<&str> {
        self.typ.as_deref()
    }

    /// يعير معرّف المفتاح الآمن `kid` إن وُجد.
    pub fn kid(&self) -> Option<&str> {
        self.kid.as_deref()
    }
}

impl TryFrom<JwtHeader> for SafeJwtHeader {
    type Error = JwtError;

    fn try_from(header: JwtHeader) -> Result<Self, Self::Error> {
        let alg = Self::validate_fields_inner(
            &header.alg,
            header.typ.as_deref(),
            header.kid.as_deref(),
            header.jku.as_deref(),
            header.x5u.as_deref(),
            header.crit.as_deref(),
        )?;
        Ok(Self {
            alg,
            typ: header.typ,
            kid: header.kid,
        })
    }
}

/// يفك ترميز مقطع ترويسة `JWT` إلى مخزن `buf` مستعار (على المكدس عادةً) دون أي تخصيص `Vec<u8>`
/// أو تخصيص سلاسل كومة للترويسات الصالحة غير المهروبة.
pub fn decode_jwt_header_into<'a>(
    header_b64: &str,
    buf: &'a mut [u8],
) -> Result<JwtHeaderRef<'a>, JwtError> {
    if header_b64.is_empty() {
        return Err(JwtError::InvalidBase64Url);
    }
    if header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: header_b64.len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    let header_bytes =
        base64url_decode_into(header_b64, buf).map_err(|_| JwtError::InvalidBase64Url)?;
    serde_json::from_slice(header_bytes).map_err(|_| JwtError::InvalidJson)
}

/// يفك ترميز مقطع ترويسة `JWT` (`Base64url` غير مبطَّن + JSON صارم يرفض `crit: null` والحقول المجهولة).
pub fn decode_jwt_header(header_b64: &str) -> Result<JwtHeader, JwtError> {
    if header_b64.is_empty() {
        return Err(JwtError::InvalidBase64Url);
    }
    if header_b64.len() > DEFAULT_MAX_JWT_HEADER_BYTES {
        return Err(JwtError::TokenTooLarge {
            actual: header_b64.len(),
            max: DEFAULT_MAX_JWT_HEADER_BYTES,
        });
    }
    let decoded_len =
        base64url_decoded_len_exact(header_b64.len()).ok_or(JwtError::InvalidBase64Url)?;
    let mut header_scratch = StackScratch::<MAX_DECODED_JWT_HEADER_BYTES>::new();
    let header_buf = header_scratch
        .init_prefix_zeroed(decoded_len)
        .map_err(|_| JwtError::InvalidBase64Url)?;
    let header_bytes =
        base64url_decode_into(header_b64, header_buf).map_err(|_| JwtError::InvalidBase64Url)?;
    serde_json::from_slice(header_bytes).map_err(|_| JwtError::InvalidJson)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::{self, SeqAccess, Visitor};

    struct LyingSizeHintSeq<'a> {
        items: std::slice::Iter<'a, &'a str>,
        hint: Option<usize>,
    }

    impl<'de> SeqAccess<'de> for LyingSizeHintSeq<'de> {
        type Error = de::value::Error;

        fn next_element_seed<T>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error>
        where
            T: de::DeserializeSeed<'de>,
        {
            match self.items.next() {
                Some(s) => seed
                    .deserialize(de::value::BorrowedStrDeserializer::<Self::Error>::new(s))
                    .map(Some),
                None => Ok(None),
            }
        }

        fn size_hint(&self) -> Option<usize> {
            self.hint
        }
    }

    #[test]
    fn borrowed_crit_visitor_caps_malicious_size_hint_without_oom() {
        let items = ["exp", "b64"];
        let seq = LyingSizeHintSeq {
            items: items.iter(),
            hint: Some(usize::MAX),
        };
        let parsed = BorrowedCritVisitor
            .visit_seq(seq)
            .expect("visit_seq must ignore malicious usize::MAX size_hint");
        assert_eq!(parsed, vec![Cow::Borrowed("exp"), Cow::Borrowed("b64")]);
        assert!(
            parsed.capacity() <= 16,
            "initial preallocation must be capped at 16, got {}",
            parsed.capacity()
        );
    }

    #[test]
    fn borrowed_crit_visitor_parses_more_than_16_entries_dynamically() {
        let items: [&str; 24] = [
            "c00", "c01", "c02", "c03", "c04", "c05", "c06", "c07", "c08", "c09", "c10", "c11",
            "c12", "c13", "c14", "c15", "c16", "c17", "c18", "c19", "c20", "c21", "c22", "c23",
        ];
        let seq = LyingSizeHintSeq {
            items: items.iter(),
            hint: Some(usize::MAX),
        };
        let parsed = BorrowedCritVisitor
            .visit_seq(seq)
            .expect("visit_seq must grow dynamically past 16 entries");
        assert_eq!(parsed.len(), 24);
        for (actual, expected) in parsed.iter().zip(items.iter()) {
            assert_eq!(actual.as_ref(), *expected);
        }

        let crit_json: String = items
            .iter()
            .map(|s| format!("\"{s}\""))
            .collect::<Vec<_>>()
            .join(",");
        let header_json = format!(r#"{{"alg":"HS256","crit":[{crit_json}]}}"#);
        let header: JwtHeaderRef<'_> = serde_json::from_str(&header_json)
            .expect("JwtHeaderRef must deserialize >16 crit entries");
        let crit = header.crit().expect("crit field must be present");
        assert_eq!(crit.len(), 24);
        assert_eq!(crit[0].as_ref(), "c00");
        assert_eq!(crit[23].as_ref(), "c23");
    }
}
