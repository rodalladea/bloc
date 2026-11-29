//! Built-in administrator interface. Shared PostgreSQL is the only authority.

mod access;
mod forms;
mod handler;
mod response;
mod view;

pub use crate::{Application, app as router};
pub(crate) use handler::handler;
pub(crate) use response::{cookie, expired, navigation};

#[cfg(test)]
mod tests;
