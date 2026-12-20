use serde::{Deserialize, Serialize};

/// Non-administrative clients authenticated with a high-entropy bearer token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    Read,
    Submit,
    Operator,
    #[serde(untagged)]
    Custom(ClientPermissions),
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ClientPermissions {
    pub queue: bool,
    pub history: bool,
    pub addfile: bool,
    pub addurl: bool,
    pub pause: bool,
    pub priority: bool,
    pub category: bool,
    pub reorder: bool,
}

impl ClientRole {
    pub fn permissions(self) -> ClientPermissions {
        if let Self::Custom(p) = self {
            return p;
        }
        let control = self == Self::Operator;
        ClientPermissions {
            queue: self != Self::Submit,
            history: self != Self::Submit,
            addfile: self != Self::Read,
            addurl: self != Self::Read,
            pause: control,
            priority: control,
            category: control,
            reorder: control,
        }
    }
}
