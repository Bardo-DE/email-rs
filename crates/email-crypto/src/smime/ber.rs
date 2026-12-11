//! BER made DER, so the `der` crate can read what real S/MIME software writes.
//!
//! CMS is specified in BER, and streaming encoders use it: an enveloped message from a mailer
//! that encrypts as it writes arrives with indefinite lengths and its ciphertext cut into a
//! constructed OCTET STRING of many pieces. The `der` crate reads DER alone. This rewrites the
//! first into the second — definite, minimal lengths, and constructed strings joined — without
//! knowing the schema.
//!
//! One thing cannot be done without the schema: a constructed context-specific tag holding only
//! OCTET STRINGs is either an IMPLICIT constructed OCTET STRING (which DER writes as one
//! primitive) or an EXPLICIT tag around one (which DER keeps). [`Implicit::Join`] reads it as the
//! first; the caller chooses it only for structures where no EXPLICIT tag wraps an OCTET STRING
//! (EnvelopedData, AuthEnvelopedData, EncryptedData), and tries plain DER first anyway.

use crate::{Error, Limit, Limits, Result};
use der::Decode;
use std::borrow::Cow;

/// How to read a constructed context-specific tag holding only OCTET STRINGs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Implicit {
    /// Leave it as it is: an EXPLICIT tag.
    Keep,
    /// Join its pieces into one primitive: an IMPLICIT OCTET STRING.
    Join,
}

/// Deepest nesting read. CMS nests a dozen levels; thousands is an attack on the stack.
const MAX_DEPTH: usize = 48;

/// `T` from `bytes`: as DER when it is, otherwise as BER rewritten, reading tags as `implicit`
/// says, and holding at most [`Limits::max_nodes`] elements. `Ok(None)` when it is neither.
///
/// # Errors
///
/// [`Limit::Nodes`] when the BER has more elements than [`Limits::max_nodes`]: a structure that
/// large is refused, not read as something that is not there.
pub(crate) fn decode<T>(bytes: &[u8], implicit: Implicit, limits: &Limits) -> Result<Option<T>>
where
    T: for<'a> Decode<'a>,
{
    match T::from_der(bytes) {
        Ok(value) => Ok(Some(value)),
        Err(_) => match to_der(bytes, implicit, limits.max_nodes()) {
            Ok(der) => Ok(T::from_der(&der).ok()),
            Err(Failure::TooManyNodes) => Err(Error::limit(Limit::Nodes)),
            Err(Failure::NotBer) => Ok(None),
        },
    }
}

/// Why BER could not be made DER.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Failure {
    /// It is not BER of one value, or is followed by anything, or nests too deep.
    NotBer,
    /// It holds more elements than the budget allows.
    TooManyNodes,
}

/// `bytes`, one BER value and nothing after it, as DER, reading at most `max_nodes` elements.
pub(crate) fn to_der(
    bytes: &[u8],
    implicit: Implicit,
    max_nodes: usize,
) -> std::result::Result<Vec<u8>, Failure> {
    let Read { node, used, .. } = read(bytes, 0, max_nodes)?;
    if used == bytes.len() {
        Ok(write(&node, implicit))
    } else {
        Err(Failure::NotBer)
    }
}

/// One value read: its tag bytes, and either its content or its children.
enum Node<'a> {
    Primitive {
        tag: &'a [u8],
        content: &'a [u8],
    },
    Constructed {
        tag: &'a [u8],
        children: Vec<Node<'a>>,
    },
}

const OCTET_STRING: u8 = 0x04;
const CONSTRUCTED: u8 = 0x20;
const CONTEXT: u8 = 0x80;

/// A value read, how many bytes it took, and what is left of the budget after it.
struct Read<'a> {
    node: Node<'a>,
    used: usize,
    budget: usize,
}

/// The value at the start of `bytes`. Each value read, children included, comes out of `budget`:
/// a few kilobytes of tiny elements would otherwise cost memory by the million.
fn read<'a>(
    bytes: &'a [u8],
    depth: usize,
    budget: usize,
) -> std::result::Result<Read<'a>, Failure> {
    let torn = || Failure::NotBer;
    if depth > MAX_DEPTH {
        return Err(Failure::NotBer);
    }
    let budget = budget.checked_sub(1).ok_or(Failure::TooManyNodes)?;
    let first = *bytes.first().ok_or_else(torn)?;
    // A tag number too big for five bits continues in base 128, up to a byte with its top bit
    // clear.
    let tag_end = if first & 0x1F == 0x1F {
        bytes
            .get(1..)
            .and_then(|rest| rest.iter().position(|b| b & 0x80 == 0))
            .ok_or_else(torn)?
            + 2
    } else {
        1
    };
    let tag = bytes.get(..tag_end).ok_or_else(torn)?;
    let len_byte = *bytes.get(tag_end).ok_or_else(torn)?;
    let after = bytes.get(tag_end + 1..).ok_or_else(torn)?;
    let constructed = first & CONSTRUCTED != 0;
    if len_byte == 0x80 {
        // Indefinite: children until the end-of-contents octets.
        if !constructed {
            return Err(Failure::NotBer);
        }
        // The iterator is the scanner's state: afterwards it says where the children ended and
        // what is left of the budget.
        let mut siblings = Children {
            rest: after,
            depth: depth + 1,
            budget,
            ends: Ends::Indefinite,
        };
        let children = siblings
            .by_ref()
            .collect::<std::result::Result<Vec<_>, _>>()?;
        return Ok(Read {
            node: Node::Constructed { tag, children },
            used: bytes.len().saturating_sub(siblings.rest.len()) + 2,
            budget: siblings.budget,
        });
    }
    let (length, digits) = if len_byte < 0x80 {
        (usize::from(len_byte), 0)
    } else {
        let digits = usize::from(len_byte & 0x7F);
        if digits > 4 {
            return Err(Failure::NotBer);
        }
        let length = after
            .get(..digits)
            .ok_or_else(torn)?
            .iter()
            .fold(0usize, |length, &b| (length << 8) | usize::from(b));
        (length, digits)
    };
    let start = tag_end + 1 + digits;
    let content = start
        .checked_add(length)
        .and_then(|end| bytes.get(start..end))
        .ok_or_else(torn)?;
    let used = start + length;
    if !constructed {
        return Ok(Read {
            node: Node::Primitive { tag, content },
            used,
            budget,
        });
    }
    let mut siblings = Children {
        rest: content,
        depth: depth + 1,
        budget,
        ends: Ends::Definite,
    };
    let children = siblings
        .by_ref()
        .collect::<std::result::Result<Vec<_>, _>>()?;
    Ok(Read {
        node: Node::Constructed { tag, children },
        used,
        budget: siblings.budget,
    })
}

/// What ends the children of a constructed value.
#[derive(Debug, Clone, Copy)]
enum Ends {
    /// The end of its content, which its length gave.
    Definite,
    /// A pair of zero octets.
    Indefinite,
}

/// The children of a constructed value, read one at a time from where the last ended: the state
/// of the walk along them is what is left of the bytes and of the budget.
struct Children<'a> {
    rest: &'a [u8],
    depth: usize,
    budget: usize,
    ends: Ends,
}

impl<'a> Iterator for Children<'a> {
    /// A child that could not be read, or the end that never came, is the [`Failure`].
    type Item = std::result::Result<Node<'a>, Failure>;

    fn next(&mut self) -> Option<Self::Item> {
        match (self.ends, self.rest.get(..2)) {
            (Ends::Definite, _) if self.rest.is_empty() => None,
            (Ends::Indefinite, Some([0, 0])) => None,
            (Ends::Indefinite, None) => Some(Err(Failure::NotBer)),
            _ => {
                let next = read(self.rest, self.depth, self.budget).and_then(|child| {
                    self.rest
                        .get(child.used..)
                        .map(|rest| (rest, child))
                        .ok_or(Failure::NotBer)
                });
                Some(next.map(|(rest, child)| {
                    self.rest = rest;
                    self.budget = child.budget;
                    child.node
                }))
            }
        }
    }
}

/// The OCTET STRING pieces under `node` joined, when `node` is made of nothing else.
fn joined(children: &[Node<'_>]) -> Option<Vec<u8>> {
    children
        .iter()
        .map(|child| match child {
            Node::Primitive { tag, content } if *tag == [OCTET_STRING] => {
                Some(Cow::Borrowed(*content))
            }
            Node::Constructed { tag, children } if *tag == [OCTET_STRING | CONSTRUCTED] => {
                joined(children).map(Cow::Owned)
            }
            _ => None,
        })
        .collect::<Option<Vec<Cow<'_, [u8]>>>>()
        .map(|pieces| pieces.concat())
}

/// `node` as DER.
fn write(node: &Node<'_>, implicit: Implicit) -> Vec<u8> {
    match node {
        Node::Primitive { tag, content } => header(tag, content),
        Node::Constructed { tag, children } => {
            let first = tag.first().copied().unwrap_or_default();
            // A constructed OCTET STRING is always joined: DER has only the primitive form.
            let primitive = if *tag == [OCTET_STRING | CONSTRUCTED] {
                joined(children).map(|bytes| (OCTET_STRING, bytes))
            } else if implicit == Implicit::Join
                && first & 0xC0 == CONTEXT
                && tag.len() == 1
                && !children.is_empty()
            {
                joined(children).map(|bytes| (first & !CONSTRUCTED, bytes))
            } else {
                None
            };
            match primitive {
                Some((tag, bytes)) => header(&[tag], &bytes),
                None => header(
                    tag,
                    &children
                        .iter()
                        .flat_map(|child| write(child, implicit))
                        .collect::<Vec<u8>>(),
                ),
            }
        }
    }
}

/// `tag`, the DER length of `content`, then `content`.
fn header(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let len = content.len();
    let length: Vec<u8> = if len < 0x80 {
        vec![len as u8]
    } else {
        let digits: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|&b| b == 0)
            .collect();
        std::iter::once(0x80 | digits.len() as u8)
            .chain(digits)
            .collect()
    };
    [tag, &length[..], content].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indefinite_lengths_and_pieced_strings_become_der() {
        // SEQUENCE (indefinite) { OCTET STRING constructed (indefinite) { "ab", "c" }, INTEGER 5 }
        let ber = [
            0x30, 0x80, 0x24, 0x80, 0x04, 0x02, b'a', b'b', 0x04, 0x01, b'c', 0x00, 0x00, 0x02,
            0x01, 0x05, 0x00, 0x00,
        ];
        let der = to_der(&ber, Implicit::Keep, 1000).unwrap();
        assert_eq!(
            der,
            [0x30, 0x08, 0x04, 0x03, b'a', b'b', b'c', 0x02, 0x01, 0x05]
        );
    }

    #[test]
    fn a_context_tag_of_octet_strings_is_joined_only_when_asked() {
        let ber = [0xA0, 0x80, 0x04, 0x01, b'x', 0x04, 0x01, b'y', 0x00, 0x00];
        assert_eq!(
            to_der(&ber, Implicit::Keep, 1000).unwrap(),
            [0xA0, 0x06, 0x04, 0x01, b'x', 0x04, 0x01, b'y']
        );
        assert_eq!(
            to_der(&ber, Implicit::Join, 1000).unwrap(),
            [0x80, 0x02, b'x', b'y']
        );
    }

    #[test]
    fn long_and_non_minimal_lengths_are_rewritten_minimal() {
        let mut ber = vec![0x04, 0x82, 0x00, 0x03, 1, 2, 3];
        assert_eq!(
            to_der(&ber, Implicit::Keep, 1000).unwrap(),
            [0x04, 0x03, 1, 2, 3]
        );
        ber = vec![0x04, 0x82, 0x01, 0x00];
        ber.extend(std::iter::repeat_n(7u8, 256));
        let der = to_der(&ber, Implicit::Keep, 1000).unwrap();
        assert_eq!(&der[..4], [0x04, 0x82, 0x01, 0x00]);
    }

    #[test]
    fn trailing_bytes_and_too_many_elements_are_refused() {
        let der = [0x30, 0x06, 0x02, 0x01, 0x05, 0x02, 0x01, 0x06];
        assert!(to_der(&der, Implicit::Keep, 3).is_ok());
        assert_eq!(
            to_der(&der, Implicit::Keep, 2),
            Err(Failure::TooManyNodes),
            "three elements, two allowed"
        );
        let mut trailing = der.to_vec();
        trailing.push(0);
        assert_eq!(
            to_der(&trailing, Implicit::Keep, 1000),
            Err(Failure::NotBer)
        );
    }

    #[test]
    fn truncated_and_absurdly_deep_input_is_refused() {
        assert_eq!(
            to_der(&[0x30, 0x05, 0x02, 0x01], Implicit::Keep, 1000),
            Err(Failure::NotBer)
        );
        assert_eq!(
            to_der(&[0x30, 0x80, 0x02, 0x01, 0x05], Implicit::Keep, 1000),
            Err(Failure::NotBer)
        );
        let deep: Vec<u8> = std::iter::repeat_n([0x30u8, 0x80], 200).flatten().collect();
        assert_eq!(to_der(&deep, Implicit::Keep, 1000), Err(Failure::NotBer));
    }

    #[test]
    fn a_structure_past_the_node_limit_is_a_limit_error_and_not_a_missing_one() {
        use der::asn1::OctetString;
        // An OCTET STRING of two pieces, indefinite: not DER, so read as BER, at 3 elements.
        let ber = [0x24, 0x80, 0x04, 0x01, b'a', 0x04, 0x01, b'b', 0x00, 0x00];
        let enough = Limits::default().with_max_nodes(3);
        assert_eq!(
            decode::<OctetString>(&ber, Implicit::Keep, &enough)
                .unwrap()
                .map(|bytes| bytes.as_bytes().to_vec()),
            Some(b"ab".to_vec())
        );
        let too_few = Limits::default().with_max_nodes(2);
        let error = decode::<OctetString>(&ber, Implicit::Keep, &too_few).unwrap_err();
        assert_eq!(error.kind(), crate::ErrorKind::LimitExceeded(Limit::Nodes));
        // Not BER at all is not a limit.
        assert!(
            decode::<OctetString>(&[0x24, 0x80], Implicit::Keep, &too_few)
                .unwrap()
                .is_none()
        );
    }
}
