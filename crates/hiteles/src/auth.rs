//! The [`Auth`] service: configuration, stores, hooks and events wired together.
//!
//! Flows are methods on [`Auth`]. Which methods exist depends on the type
//! parameters, so a missing capability is a compile error:
//!
//! - `St`: the store. Needs only the store traits the flows you call require.
//! - `M`: session strategy marker, [`Jwt`] (default) or [`Database`]. Moving to
//!   [`Database`] requires `St: UserStore + SessionStore`.
//! - `H`, `Ev`: hooks and events, defaulting to [`DefaultHooks`] and [`NoEvents`].
//! - `Se`, `V`: magic-link sender and credentials verifier. Until provided, the
//!   flows that need them are not available.

use std::marker::PhantomData;
use std::sync::Arc;

pub use crate::flow::session::{Database, Jwt, SessionMode};

use crate::config::{AuthConfig, SessionStrategy};
use crate::email::{LinkBuilder, MagicLinkDelivery, MagicLinkSender, NoSender};
use crate::events::{AuthEvents, NoEvents};
use crate::flow::credentials::NoVerifier;
use crate::hooks::{AuthHooks, DefaultHooks};
use crate::store::{SessionStore, UserStore};
use crate::token::{JwsCodec, SessionTokenCodec};

/// Settings plus the token codec; the parts of [`Auth`] that session modes need.
pub struct Core {
    pub(crate) config: AuthConfig,
    pub(crate) codec: Arc<dyn SessionTokenCodec>,
}

/// The authentication service.
pub struct Auth<St, M = Jwt, H = DefaultHooks, Ev = NoEvents, Se = NoSender, V = NoVerifier> {
    pub(crate) core: Core,
    pub(crate) store: St,
    pub(crate) hooks: H,
    pub(crate) events: Ev,
    pub(crate) sender: Se,
    pub(crate) verifier: V,
    /// `M` is a pure type-level marker ([`Jwt`] or [`Database`]); no value of it
    /// is ever stored. `PhantomData` is needed so the parameter counts as used.
    ///
    /// `fn() -> M` is chosen over plain `M` on purpose: a function pointer is
    /// always `Send + Sync`, so `Auth` is `Send`/`Sync` based on its real fields
    /// (store, hooks, ...) and never on the marker. The compiler also treats the
    /// struct as not owning an `M`, so there is no drop-check obligation, and
    /// `Auth` stays covariant in `M`.
    _mode: PhantomData<fn() -> M>,
}

impl<St> Auth<St, Jwt> {
    /// A service using stateless JWT sessions, default hooks and no events.
    ///
    /// Use [`NoStore`](crate::store::NoStore) for `store` when no flow needs one.
    pub fn new(config: AuthConfig, store: St) -> Self {
        let codec =
            Arc::new(JwsCodec::new(config.secrets.clone()).audience(config.audience.clone()));
        Self {
            core: Core { config, codec },
            store,
            hooks: DefaultHooks,
            events: NoEvents,
            sender: NoSender,
            verifier: NoVerifier,
            _mode: PhantomData,
        }
    }
}

impl<St, H, Ev, Se, V> Auth<St, Jwt, H, Ev, Se, V> {
    /// Switches to database sessions.
    ///
    /// Requires the store to implement [`UserStore`] and [`SessionStore`]; a
    /// store without them is rejected at compile time:
    ///
    /// ```compile_fail,E0277
    /// use hiteles::{auth::Auth, config::AuthConfig, store::NoStore};
    ///
    /// let config = AuthConfig::builder().secret("s-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx").build().unwrap();
    /// let _ = Auth::new(config, NoStore).database_sessions();
    /// ```
    ///
    /// A store that implements them is accepted:
    ///
    /// ```
    /// # #[cfg(feature = "testing")] {
    /// use hiteles::{auth::Auth, config::AuthConfig, testing::MemoryStore};
    ///
    /// let config = AuthConfig::builder().secret("s-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx").build().unwrap();
    /// let _ = Auth::new(config, MemoryStore::new()).database_sessions();
    /// # }
    /// ```
    pub fn database_sessions(self) -> Auth<St, Database, H, Ev, Se, V>
    where
        St: UserStore + SessionStore,
    {
        self.with_mode()
    }
}

impl<St, M, H, Ev, Se, V> Auth<St, M, H, Ev, Se, V> {
    fn with_mode<M2>(self) -> Auth<St, M2, H, Ev, Se, V> {
        Auth {
            core: self.core,
            store: self.store,
            hooks: self.hooks,
            events: self.events,
            sender: self.sender,
            verifier: self.verifier,
            _mode: PhantomData,
        }
    }

    /// Replaces the hooks.
    pub fn with_hooks<H2: AuthHooks>(self, hooks: H2) -> Auth<St, M, H2, Ev, Se, V> {
        Auth {
            core: self.core,
            store: self.store,
            hooks,
            events: self.events,
            sender: self.sender,
            verifier: self.verifier,
            _mode: PhantomData,
        }
    }

    /// Replaces the event observer.
    pub fn with_events<Ev2: AuthEvents>(self, events: Ev2) -> Auth<St, M, H, Ev2, Se, V> {
        Auth {
            core: self.core,
            store: self.store,
            hooks: self.hooks,
            events,
            sender: self.sender,
            verifier: self.verifier,
            _mode: PhantomData,
        }
    }

    /// Provides the magic-link sender and the builder of the link it delivers,
    /// enabling the magic-link flows.
    pub fn with_magic_link<S: MagicLinkSender>(
        self,
        sender: S,
        links: impl LinkBuilder + 'static,
    ) -> Auth<St, M, H, Ev, MagicLinkDelivery<S>, V> {
        Auth {
            core: self.core,
            store: self.store,
            hooks: self.hooks,
            events: self.events,
            sender: MagicLinkDelivery {
                sender,
                links: Arc::new(links),
            },
            verifier: self.verifier,
            _mode: PhantomData,
        }
    }

    /// Provides the credentials verifier, enabling credentials sign-in.
    pub fn with_verifier<V2>(self, verifier: V2) -> Auth<St, M, H, Ev, Se, V2> {
        Auth {
            core: self.core,
            store: self.store,
            hooks: self.hooks,
            events: self.events,
            sender: self.sender,
            verifier,
            _mode: PhantomData,
        }
    }

    /// The configuration in use.
    pub fn config(&self) -> &AuthConfig {
        &self.core.config
    }

    /// The store in use.
    pub fn store(&self) -> &St {
        &self.store
    }

    /// The session strategy selected by the type parameter.
    pub fn strategy(&self) -> SessionStrategy
    where
        M: SessionMode<St>,
    {
        M::STRATEGY
    }
}
