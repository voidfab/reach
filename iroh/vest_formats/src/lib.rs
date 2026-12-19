//! Two of reach's signed formats as Vest generates them from `vest/*.vest`, each
//! with a parser, a serializer and the proofs Verus checks (one value, one encoding). A test oracle: the fuzz target
//! beside this crate holds the hand-written decoders to these. Nothing that ships depends on it.
//! Both modules are generated; change the description and regenerate them with Vest.

// The formatter is kept out of both: the tree holds the compiler's bytes, which a regeneration compares.
#[rustfmt::skip]
pub mod beat;
#[rustfmt::skip]
pub mod delegation;
