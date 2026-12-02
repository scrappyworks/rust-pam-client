//! Conversation trait definition module

/***********************************************************************
 * (c) 2021 Christoph Grenz <christophg+gitorious @ grenz-bonn.de>     *
 *                                                                     *
 * This Source Code Form is subject to the terms of the Mozilla Public *
 * License, v. 2.0. If a copy of the MPL was not distributed with this *
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.            *
 ***********************************************************************/

#![forbid(unsafe_code)]

use crate::error::ErrorCode;
use std::ffi::{CStr, CString};
use std::result::Result;

/// Trait for PAM conversation functions
///
/// Implement this for custom behaviour when a PAM module asks for usernames,
/// passwords, etc. or wants to show a message to the user
#[rustversion::attr(since(1.48), doc(alias = "pam_conv"))]
pub trait ConversationHandler {
	/// Called by [`Context`][`crate::Context`] directly after taking ownership
	/// of the handler.
	///
	/// May be called multiple times if
	/// [`Context::replace_conversation()`][`crate::Context::replace_conversation`]
	/// is used. In this case it is called each time a context takes ownership
	/// and passed the current target username of that context (if any) as the
	/// argument.
	///
	/// The default implementation does nothing.
	fn init(&mut self, _default_user: Option<&str>) {}

	/// Obtains a string whilst echoing text (e.g. username)
	///
	/// # Errors
	/// You should return one of the following error codes on failure.
	/// - [`ErrorCode::CONV_ERR`]: Conversation failure.
	/// - [`ErrorCode::BUF_ERR`]: Memory allocation error.
	/// - [`ErrorCode::CONV_AGAIN`]: no result yet, the PAM library should
	///   pass [`ErrorCode::INCOMPLETE`] to the application and let it
	///   try again later.
	fn prompt_echo_on(&mut self, prompt: &CStr) -> Result<CString, ErrorCode>;

	/// Obtains a string without echoing any text (e.g. password)
	///
	/// # Errors
	/// You should return one of the following error codes on failure.
	/// - [`ErrorCode::CONV_ERR`]: Conversation failure.
	/// - [`ErrorCode::BUF_ERR`]: Memory allocation error.
	/// - [`ErrorCode::CONV_AGAIN`]: no result yet, the PAM library should
	///   pass [`ErrorCode::INCOMPLETE`] to the application and let it
	///   try again later.
	fn prompt_echo_off(&mut self, prompt: &CStr) -> Result<CString, ErrorCode>;

	/// Displays some text.
	fn text_info(&mut self, msg: &CStr);

	/// Displays an error message.
	fn error_msg(&mut self, msg: &CStr);

	/// Obtains a yes/no answer (Linux specific).
	///
	/// The default implementation calls `prompt_echo_on` and maps any answer
	/// starting with 'y' or 'j' to "yes" and everything else to "no".
	///
	/// # Errors
	/// You should return one of the following error codes on failure.
	/// - [`ErrorCode::CONV_ERR`]: Conversation failure.
	/// - [`ErrorCode::BUF_ERR`]: Memory allocation error.
	/// - [`ErrorCode::CONV_AGAIN`]: no result yet, the PAM library should
	///   pass [`ErrorCode::INCOMPLETE`] to the application and let it
	///   try again later.
	fn radio_prompt(&mut self, prompt: &CStr) -> Result<bool, ErrorCode> {
		let prompt = [prompt.to_bytes(), b" [y/N]\0"].concat();

		self.prompt_echo_on(CStr::from_bytes_with_nul(&prompt).unwrap())
			.map(|s| matches!(s.as_bytes_with_nul()[0], b'Y' | b'y' | b'j' | b'J'))
	}

	/// Exchanges binary data (Linux specific, experimental).
	///
	/// The default implementation returns a conversation error.
	///
	/// # Errors
	/// You should return one of the following error codes on failure.
	/// - [`ErrorCode::CONV_ERR`]: Conversation failure.
	/// - [`ErrorCode::BUF_ERR`]: Memory allocation error.
	/// - [`ErrorCode::CONV_AGAIN`]: no result yet, the PAM library should
	///   pass [`ErrorCode::INCOMPLETE`] to the application and let it
	///   try again later.
	fn binary_prompt(&mut self, _type: u8, _data: &[u8]) -> Result<(u8, Vec<u8>), ErrorCode> {
		Err(ErrorCode::CONV_ERR)
	}

	/// Called when a conversation round ends with an error reported to PAM.
	///
	/// This happens if a handler method returned an error, a message style was
	/// unsupported, or the response buffer could not be allocated or filled.
	/// Responses already collected for that round have been wiped and
	/// discarded. Not called when the conversation succeeds.
	///
	/// The default implementation does nothing.
	fn conversation_failed(&mut self) {}
}

macro_rules! impl_for_wrapper {
	($type:ty) => {
		impl_for_wrapper!($type, <>);
	};
	($type:ty, $($params:tt)*) => {
		impl $($params)* ConversationHandler for $type {
			#[inline]
			fn init(&mut self, default_user: Option<&str>) {
				(**self).init(default_user)
			}

			#[inline]
			fn prompt_echo_on(&mut self, prompt: &CStr) -> Result<CString, ErrorCode> {
				(**self).prompt_echo_on(prompt)
			}

			#[inline]
			fn prompt_echo_off(&mut self, prompt: &CStr) -> Result<CString, ErrorCode> {
				(**self).prompt_echo_off(prompt)
			}

			#[inline]
			fn text_info(&mut self, msg: &CStr) {
				(**self).text_info(msg)
			}

			#[inline]
			fn error_msg(&mut self, msg: &CStr) {
				(**self).error_msg(msg)
			}

			#[inline]
			fn radio_prompt(&mut self, prompt: &CStr) -> Result<bool, ErrorCode> {
				(**self).radio_prompt(prompt)
			}

			#[inline]
			fn binary_prompt(
				&mut self,
				type_: u8,
				data: &[u8],
			) -> Result<(u8, Vec<u8>), ErrorCode> {
				(**self).binary_prompt(type_, data)
			}

			#[inline]
			fn conversation_failed(&mut self) {
				(**self).conversation_failed()
			}
		}
	};
}
impl_for_wrapper!(&'a mut T, <'a, T: ConversationHandler + ?Sized>);
impl_for_wrapper!(Box<T>, <T: ConversationHandler + ?Sized>);

#[cfg(test)]
mod tests {
	use super::*;

	#[derive(Default)]
	struct Counter(u32);

	impl ConversationHandler for Counter {
		fn prompt_echo_on(&mut self, _: &CStr) -> Result<CString, ErrorCode> {
			Err(ErrorCode::CONV_ERR)
		}
		fn prompt_echo_off(&mut self, _: &CStr) -> Result<CString, ErrorCode> {
			Err(ErrorCode::CONV_ERR)
		}
		fn text_info(&mut self, _: &CStr) {}
		fn error_msg(&mut self, _: &CStr) {}
		fn conversation_failed(&mut self) {
			self.0 += 1;
		}
	}

	#[test]
	fn test_conversation_failed_forwarded() {
		let mut inner = Counter::default();
		{
			let mut by_ref: &mut Counter = &mut inner;
			ConversationHandler::conversation_failed(&mut by_ref);
		}
		let mut boxed: Box<dyn ConversationHandler> = Box::new(Counter::default());
		boxed.conversation_failed();
		let mut boxed_counter = Box::new(Counter::default());
		ConversationHandler::conversation_failed(&mut boxed_counter);
		assert_eq!(inner.0, 1);
		assert_eq!(boxed_counter.0, 1);
	}
}
