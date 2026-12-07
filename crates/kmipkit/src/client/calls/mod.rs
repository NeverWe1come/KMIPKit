//! The fluent calls: one method of [`Client`] per operation, and the methods
//! that refine each request.
//!
//! Nothing here encodes or sends: the methods fill the request types of
//! [`protocol::operations`](crate::protocol::operations), and [`Call::send`]
//! hands the request to [`Client::send`].
//!
//! The methods of [`Client`] take what an operation always needs; the methods
//! of [`Call`] add what is asked most often; [`Call::with`] reaches every
//! other field of the request. The calls are grouped like the operations in
//! the user's mind, one file each:
//!
//! - `objects`: creating, storing, fetching and retiring managed objects;
//! - `attributes`: reading and changing their attributes;
//! - `cryptography`: using keys on the server;
//! - `server`: what the server supports, sessions and asynchronous requests.

mod attributes;
mod cryptography;
mod objects;
mod server;

use super::{Client, Error};
use crate::protocol::operations::Operation;

/// A request that is being prepared: refine it with the methods available
/// for its operation, then [`send`](Call::send) it.
#[derive(Debug)]
#[must_use = "a call does nothing until it is sent"]
pub struct Call<'c, O: Operation> {
    client: &'c mut Client,
    request: O,
}

impl<O: Operation> Call<'_, O> {
    /// Sends the request and returns the server's response.
    pub fn send(self) -> Result<O::Response, Error> {
        self.client.send(&self.request)
    }

    /// The request as it would be sent.
    pub fn request(&self) -> &O {
        &self.request
    }

    /// Changes any field of the request, for what no method of the call
    /// covers:
    ///
    /// ```no_run
    /// # fn example(client: &mut kmipkit::Client) -> Result<(), kmipkit::Error> {
    /// client
    ///     .locate()
    ///     .with(|request| request.offset_items = Some(20))
    ///     .send()?;
    /// # Ok(())
    /// # }
    /// ```
    pub fn with(mut self, change: impl FnOnce(&mut O)) -> Self {
        change(&mut self.request);
        self
    }
}

impl Client {
    fn call<O: Operation>(&mut self, request: O) -> Call<'_, O> {
        Call {
            client: self,
            request,
        }
    }
}

/// Declares, for each operation listed, the method of [`Client`] that names
/// the one object it acts on and nothing else.
macro_rules! calls_on_one_object {
    ($( $(#[$doc:meta])* $method:ident => $request:ident, )*) => {
        impl Client {
            $(
                $(#[$doc])*
                pub fn $method(
                    &mut self,
                    unique_identifier: impl Into<Identifier>,
                ) -> Call<'_, $request> {
                    self.call($request {
                        unique_identifier: Some(unique_identifier.into()),
                    })
                }
            )*
        }
    };
}

/// Declares `attribute` and `name` for the calls whose request has a list of
/// attributes for a new object. `required` is for an `attributes` field that
/// is always sent, `optional` for one that is sent only if it has something.
macro_rules! calls_with_attributes {
    (required: $($request:ident),*) => {
        $(
            impl Call<'_, $request> {
                /// Adds an attribute for the new object.
                pub fn attribute(mut self, attribute: Attribute) -> Self {
                    self.request.attributes.push(attribute);
                    self
                }

                /// Gives the new object a name.
                pub fn name(self, name: impl Into<String>) -> Self {
                    self.attribute(Attribute::Name(Name::new(name)))
                }
            }
        )*
    };
    (optional: $($request:ident),*) => {
        $(
            impl Call<'_, $request> {
                /// Adds an attribute for the new object.
                pub fn attribute(mut self, attribute: Attribute) -> Self {
                    self.request.attributes.get_or_insert_default().push(attribute);
                    self
                }

                /// Gives the new object a name.
                pub fn name(self, name: impl Into<String>) -> Self {
                    self.attribute(Attribute::Name(Name::new(name)))
                }
            }
        )*
    };
}

use {calls_on_one_object, calls_with_attributes};
