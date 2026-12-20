use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// UUIDv7 identifier for an HTTP exchange (request + optional response).
///
/// v7 is time-ordered; useful for cursor pagination over history without
/// needing a monotonic `id` column.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExchangeId(pub Uuid);

impl ExchangeId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
    pub fn as_uuid(&self) -> Uuid {
        self.0
    }
}

impl Default for ExchangeId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for ExchangeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SessionId(pub Uuid);

impl SessionId {
    pub fn new() -> Self {
        Self(Uuid::now_v7())
    }
}

impl Default for SessionId {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(&self.0, f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exchange_id_is_uuid_v7_and_unique() {
        let a = ExchangeId::new();
        let b = ExchangeId::new();
        assert_ne!(a, b, "fresh ids must be distinct");
        assert_eq!(a.as_uuid().get_version_num(), 7, "must be a UUIDv7");
        assert_eq!(b.as_uuid().get_version_num(), 7);
    }

    #[test]
    fn exchange_id_display_matches_inner_uuid() {
        let id = ExchangeId::new();
        assert_eq!(id.to_string(), id.as_uuid().to_string());
    }

    #[test]
    fn exchange_id_serializes_transparently_as_a_bare_string() {
        let id = ExchangeId::new();
        let json = serde_json::to_string(&id).unwrap();
        // `#[serde(transparent)]` => just the quoted uuid, no wrapper object.
        assert_eq!(json, format!("\"{}\"", id));
        // And it round-trips back to the same id.
        let back: ExchangeId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, id);
    }

    #[test]
    fn exchange_id_deserializes_from_a_known_uuid_literal() {
        let back: ExchangeId =
            serde_json::from_str("\"0190af00-0000-7000-8000-000000000000\"").unwrap();
        assert_eq!(back.to_string(), "0190af00-0000-7000-8000-000000000000");
    }

    #[test]
    fn session_id_is_uuid_v7_unique_and_round_trips() {
        let a = SessionId::new();
        let b = SessionId::new();
        assert_ne!(a, b);
        assert_eq!(a.0.get_version_num(), 7);
        let json = serde_json::to_string(&a).unwrap();
        assert_eq!(json, format!("\"{}\"", a));
        let back: SessionId = serde_json::from_str(&json).unwrap();
        assert_eq!(back, a);
    }

    #[test]
    fn default_produces_a_fresh_valid_id() {
        let d = ExchangeId::default();
        assert_eq!(d.as_uuid().get_version_num(), 7);
        assert_ne!(ExchangeId::default(), ExchangeId::default());
        assert_ne!(SessionId::default(), SessionId::default());
    }
}
