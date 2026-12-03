//! Typed 22-byte ADRS encodings from the draft.

pub(crate) struct Address {
    /// Hypertree layer (stateless) or FXMSS node height (stateful).
    pub(crate) height: u8,
    /// XMSS tree index (stateless) or FXMSS node index (stateful).
    pub(crate) index: u64,
    pub(crate) kind: AddressKind,
}

pub(crate) enum AddressKind {
    WotsTwHash {
        keypair: u32,
        chain: u32,
        hash: u32,
    },
    WotsTwPrf {
        keypair: u32,
        chain: u32,
    },
    WotsTwPk {
        keypair: u32,
    },
    XmssTree {
        height: u32,
        index: u32,
    },
    ForsTree {
        keypair: u32,
        height: u32,
        index: u32,
    },
    ForsRoots {
        keypair: u32,
    },
    #[allow(dead_code)] // Only used when signing.
    ForsPrf {
        keypair: u32,
        index: u32,
    },
    WotsCHash {
        chain: u32,
        hash: u32,
    },
    WotsCPrf {
        balanced: bool,
        depth: u8,
        chain: u32,
    },
    WotsCPk,
    WotsCGrind,
    FxmssTree,
}

impl Address {
    pub(crate) fn to_bytes(&self) -> [u8; 22] {
        use AddressKind::*;

        let (tag, words) = match self.kind {
            WotsTwHash {
                keypair,
                chain,
                hash,
            } => (0, [keypair, chain, hash]),
            WotsTwPrf { keypair, chain } => (5, [keypair, chain, 0]),
            WotsTwPk { keypair } => (1, [keypair, 0, 0]),
            XmssTree { height, index } => (2, [0, height, index]),
            ForsTree {
                keypair,
                height,
                index,
            } => (3, [keypair, height, index]),
            ForsRoots { keypair } => (4, [keypair, 0, 0]),
            ForsPrf { keypair, index } => (6, [keypair, 0, index]),
            WotsCHash { chain, hash } => (16, [0, chain, hash]),
            WotsCPrf {
                balanced,
                depth,
                chain,
            } => (
                21,
                [
                    u32::from_be_bytes([u8::from(balanced), depth, 0, 0]),
                    chain,
                    0,
                ],
            ),
            WotsCPk => (17, [0; 3]),
            WotsCGrind => (22, [0; 3]),
            FxmssTree => (18, [0; 3]),
        };

        let mut bytes = [0; 22];
        bytes[0] = self.height;
        bytes[1..9].copy_from_slice(&self.index.to_be_bytes());
        bytes[9] = tag;
        let [word1, word2, word3] = words.map(u32::to_be_bytes);
        bytes[10..14].copy_from_slice(&word1);
        bytes[14..18].copy_from_slice(&word2);
        bytes[18..22].copy_from_slice(&word3);
        bytes
    }
}

#[cfg(test)]
mod tests {
    use super::{Address, AddressKind::*};

    #[test]
    fn matches_python_reference_address_encodings() {
        // Same inputs as verify_address_serialization() in the Python tests.
        let keypair = 0x1112_1314;
        let chain = 0x2122_2324;
        let hash = 0x3132_3334;
        let height = chain;
        let index = hash;
        let depth = 0x92;

        let cases = [
            (
                WotsTwHash {
                    keypair,
                    chain,
                    hash,
                },
                b"\x00\x11\x12\x13\x14\x21\x22\x23\x24\x31\x32\x33\x34",
            ),
            (
                WotsTwPrf { keypair, chain },
                b"\x05\x11\x12\x13\x14\x21\x22\x23\x24\0\0\0\0",
            ),
            (
                WotsTwPk { keypair },
                b"\x01\x11\x12\x13\x14\0\0\0\0\0\0\0\0",
            ),
            (
                XmssTree { height, index },
                b"\x02\0\0\0\0\x21\x22\x23\x24\x31\x32\x33\x34",
            ),
            (
                ForsTree {
                    keypair,
                    height,
                    index,
                },
                b"\x03\x11\x12\x13\x14\x21\x22\x23\x24\x31\x32\x33\x34",
            ),
            (
                ForsRoots { keypair },
                b"\x04\x11\x12\x13\x14\0\0\0\0\0\0\0\0",
            ),
            (
                ForsPrf { keypair, index },
                b"\x06\x11\x12\x13\x14\0\0\0\0\x31\x32\x33\x34",
            ),
            (
                WotsCHash { chain, hash },
                b"\x10\0\0\0\0\x21\x22\x23\x24\x31\x32\x33\x34",
            ),
            (
                WotsCPrf {
                    balanced: true,
                    depth,
                    chain,
                },
                b"\x15\x01\x92\0\0\x21\x22\x23\x24\0\0\0\0",
            ),
            (
                WotsCPrf {
                    balanced: false,
                    depth,
                    chain,
                },
                b"\x15\x00\x92\0\0\x21\x22\x23\x24\0\0\0\0",
            ),
            (WotsCPk, b"\x11\0\0\0\0\0\0\0\0\0\0\0\0"),
            (WotsCGrind, b"\x16\0\0\0\0\0\0\0\0\0\0\0\0"),
            (FxmssTree, b"\x12\0\0\0\0\0\0\0\0\0\0\0\0"),
        ];

        for (kind, suffix) in cases {
            let bytes = Address {
                height: 7,
                index: 0x0102_0304_0506_0708,
                kind,
            }
            .to_bytes();
            assert_eq!(&bytes[..9], b"\x07\x01\x02\x03\x04\x05\x06\x07\x08");
            assert_eq!(&bytes[9..], suffix);
        }
    }
}
