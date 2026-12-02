//! Functions interfacing with the conversation callback from C code

/***********************************************************************
 * (c) 2021-2022 Christoph Grenz <christophg+gitorious @ grenz-bonn.de>*
 *                                                                     *
 * This Source Code Form is subject to the terms of the Mozilla Public *
 * License, v. 2.0. If a copy of the MPL was not distributed with this *
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.            *
 ***********************************************************************/

use crate::error::ErrorCode;
use crate::resp_buf::ResponseBuffer;
use crate::ConversationHandler;
use crate::PAM_SUCCESS;

use libc::{c_char, c_int, c_void};
use pam_sys::PAM_BUF_ERR;
use pam_sys::{
	pam_conv as PamConversation, pam_message as PamMessage, pam_response as PamResponse,
};
use std::ffi::{CStr, CString};
use std::mem::size_of;
use std::ptr::NonNull;
use std::slice;

/// Wraps `callback` along with [`pam_converse<T>`] for handing to libpam.
pub(crate) fn into_pam_conv<T: ConversationHandler>(callback: Box<T>) -> PamConversation {
	PamConversation {
		conv: Some(pam_converse::<T>),
		appdata_ptr: Box::into_raw(callback).cast(),
	}
}

/// Extracts the pointer to the conversation handler of type `T`.
///
/// Performs the reverse of [`into_pam_conv()`] (except for not rebuilding a `Box`).
///
/// There is no check that `T` is the correct type. Unsafe code dereferencing
/// the returned pointer must make sure that the types match.
///
/// # Panics
/// Panics on null pointers in the `pam_conv` structure.
pub(crate) fn from_pam_conv<T>(conv: &PamConversation) -> *mut T {
	assert!(conv.conv.is_some());
	assert!(!conv.appdata_ptr.is_null());
	conv.appdata_ptr.cast()
}

/// Maps `prompt_*` success results to `Option<CString>`.
///
/// Might get more complex in case we change the function signatures in the
/// future.
#[allow(clippy::unnecessary_wraps)]
#[inline]
const fn map_conv_string(input: CString) -> Option<CString> {
	Some(input)
}

/// Converts the message pointer into a slice for easy iteration.
///
/// Version for Linux, NetBSD and similar platforms that interpret
/// `**PamMessage` as "array of pointers to `PamMessage` structs".
#[cfg(not(target_os = "solaris"))]
#[inline]
fn msg_to_slice<'a>(msg: NonNull<*const PamMessage>, num_msg: usize) -> &'a [*const PamMessage] {
	// This is sound, as the slice has the same layout as the "array of ptrs
	// to PamMessage structs" and msgs lives at least until we return. The
	// entries are not assumed to be non-null; see `msg_entry`.
	unsafe { slice::from_raw_parts(msg.as_ptr(), num_msg) }
}

/// Resolves one entry of the message array, `None` for a null entry.
///
/// # Safety
/// A non-null `entry` must point to a `PamMessage` that stays valid for the
/// returned lifetime.
#[cfg(not(target_os = "solaris"))]
#[inline]
unsafe fn msg_entry(entry: &*const PamMessage) -> Option<&PamMessage> {
	unsafe { entry.as_ref() }
}

/// Converts the message pointer into a slice for easy iteration.
///
/// Version for Solaris and similar platforms that interpret `**PamMessage`
/// as "pointer to array of PamMessage structs".
#[cfg(target_os = "solaris")]
#[inline]
fn msg_to_slice<'a>(msg: NonNull<*const PamMessage>, num_msg: usize) -> &'a [PamMessage] {
	// This is sound, as *[PamMessage] has the same layout as "ptr to array
	// of PamMessage structs" and msgs lives at least until we return.
	unsafe { slice::from_raw_parts(*msg.as_ptr(), num_msg) }
}

/// Resolves one entry of the message array; entries cannot be null here.
#[cfg(target_os = "solaris")]
#[inline]
///
/// # Safety
/// `entry` is a valid reference, so this is always sound.
const unsafe fn msg_entry(entry: &PamMessage) -> Option<&PamMessage> {
	Some(entry)
}

/// Maximum supported message number (for Linux and similar)
#[cfg(not(target_os = "solaris"))]
#[allow(clippy::cast_possible_wrap)]
const fn max_msg_num() -> isize {
	isize::MAX / size_of::<*const PamMessage>() as isize
}

/// Maximum supported message number (for Solaris)
#[cfg(target_os = "solaris")]
#[allow(clippy::cast_possible_wrap)]
const fn max_msg_num() -> isize {
	isize::MAX / size_of::<PamMessage>() as isize
}

/// Interprets the message content as a null-terminated string
///
/// NULL pointers are converted into empty string as a safety measure.
///
/// # Safety
/// This is sound as long as the message type implies a non-binary message
/// and the PAM modules play by the rules.
const unsafe fn msg_content_as_cstr<'a>(msg: *const c_char) -> &'a CStr {
	if msg.is_null() {
		c""
	} else {
		unsafe { CStr::from_ptr(msg) }
	}
}

/// Interprets the message content as a binary pseudo-struct
///
/// NULL pointers are converted into empty data as a safety measure.
///
/// # Safety
/// This is sound as long as the message type implies a binary message
/// and the PAM modules play by the rules.
#[cfg(target_os = "linux")]
unsafe fn msg_content_to_bin<'a>(msg: *const c_char) -> (u8, &'a [u8]) {
	if msg.is_null() {
		(0, &[])
	} else {
		// Decode length and data
		// Sound as long as the PAM modules set the length correctly
		let msg = msg.cast::<u8>();
		let len = unsafe { u32::from_be_bytes(*(msg.cast::<[u8; 4]>())) };
		// Subtract header length
		let Some(len) = len.checked_sub(5) else {
			return (0, &[]);
		};
		let type_ = unsafe { *msg.add(4) };
		let data = unsafe { slice::from_raw_parts(msg.add(5), len as usize) };
		(type_, data)
	}
}

/// Conversation function C library callback.
///
/// Will be called by C code when a conversation is requested. Does sanity
/// checks, prepares a response buffer and calls the conversation function
/// identified by `T` and `appdata_ptr` for each message.
pub(crate) unsafe extern "C" fn pam_converse<T: ConversationHandler>(
	num_msg: c_int,
	msg: *mut *const PamMessage,
	out_resp: *mut *mut PamResponse,
	appdata_ptr: *mut c_void,
) -> c_int {
	const MAX_MSG_NUM: usize = max_msg_num() as usize;

	// Without a handler there is nobody to notify.
	let Some(appdata_ptr) = NonNull::new(appdata_ptr) else {
		return PAM_BUF_ERR as c_int;
	};

	// Extract conversation handler from `appdata_ptr`.
	// This is sound, as we did the reverse in `into_pam_conv`.
	let handler = unsafe { &mut *appdata_ptr.cast::<T>().as_ptr() };

	// Validate the remaining input
	let (Some(num_msg), Some(msg), Some(out_resp)) = (
		usize::try_from(num_msg)
			.ok()
			.and_then(|n| (n < MAX_MSG_NUM).then_some(n)),
		NonNull::new(msg),
		NonNull::new(out_resp),
	) else {
		handler.conversation_failed();
		return PAM_BUF_ERR as c_int;
	};

	// Prepare response buffer
	let mut responses = match ResponseBuffer::new(num_msg as isize) {
		Ok(buf) => buf,
		Err(e) => {
			handler.conversation_failed();
			return e.code().repr();
		}
	};

	// Cast `msg` with `num_msg` to a slice for easy iteration.
	let messages = msg_to_slice(msg, num_msg);

	// Call conversation handler for each message. On failure `responses` is
	// dropped, which wipes and frees everything collected so far.
	let outcome: Result<(), ErrorCode> = (|| {
		for (i, entry) in messages.iter().enumerate() {
			// A null entry is a broken module: refuse the conversation.
			// Sound: PAM keeps every message alive until the callback returns.
			let Some(message) = (unsafe { msg_entry(entry) }) else {
				return Err(ErrorCode::CONV_ERR);
			};
			match message.msg_style as c_int {
				// Special case: experimental binary messages (Linux)
				#[cfg(target_os = "linux")]
				pam_sys::PAM_BINARY_PROMPT => {
					let (type_, data) = unsafe { msg_content_to_bin(message.msg.cast()) };
					let result = handler.binary_prompt(type_, data);
					match result {
						Ok((response_type, data)) => {
							// Wipe the reply on every path, including errors.
							let data = zeroize::Zeroizing::new(data);
							responses
								.put_binary(i, response_type, &data)
								.map_err(|e| e.code())?;
						}
						Err(code) => return Err(code),
					}
				}
				// All other cases
				_ => {
					// Delegate to the correct handler method based on `msg_style`
					let result = match message.msg_style as c_int {
						pam_sys::PAM_PROMPT_ECHO_ON => {
							let text = unsafe { msg_content_as_cstr(message.msg.cast()) };
							handler.prompt_echo_on(text).map(map_conv_string)
						}
						pam_sys::PAM_PROMPT_ECHO_OFF => {
							let text = unsafe { msg_content_as_cstr(message.msg.cast()) };
							handler.prompt_echo_off(text).map(map_conv_string)
						}
						pam_sys::PAM_TEXT_INFO => {
							let text = unsafe { msg_content_as_cstr(message.msg.cast()) };
							handler.text_info(text);
							Ok(None)
						}
						pam_sys::PAM_ERROR_MSG => {
							let text = unsafe { msg_content_as_cstr(message.msg.cast()) };
							handler.error_msg(text);
							Ok(None)
						}
						#[cfg(target_os = "linux")]
						pam_sys::PAM_RADIO_TYPE => {
							let text = unsafe { msg_content_as_cstr(message.msg.cast()) };
							handler.radio_prompt(text).map(|b| {
								if b {
									Some(c"yes".to_owned())
								} else {
									Some(c"no".to_owned())
								}
							})
						}
						_ => Err(ErrorCode::CONV_ERR),
					};

					// Process response and bail out on errors
					match result {
						Ok(response) => responses.put(i, response).map_err(|e| e.code())?,
						Err(code) => return Err(code),
					}
				}
			}
		}
		Ok(())
	})();

	if let Err(code) = outcome {
		// Wipe and free the partial responses before notifying the handler.
		drop(responses);
		handler.conversation_failed();
		return code.repr();
	}

	// Transfer responses to caller and return.
	// Sound as long as the PAM modules play by the rules..
	unsafe { out_resp.write(responses.into()) };
	PAM_SUCCESS
}

#[cfg(test)]
mod tests {
	use super::*;
	use crate::conv_mock::{Conversation, LogEntry};
	use crate::conv_null::Conversation as NullConversation;
	use libc::free;
	use std::ptr;

	fn make_handler() -> Box<Conversation> {
		Box::new(Conversation::with_credentials("test usër", "paßword"))
	}

	/// Check edge cases for invalid parameters to `pam_conv`
	#[test]
	fn test_edge_cases() {
		let pam_conv = into_pam_conv(make_handler());
		let c_callback = pam_conv.conv.unwrap();
		let appdata = pam_conv.appdata_ptr;

		let text = c"";
		let mut msg = PamMessage {
			msg_style: pam_sys::PAM_PROMPT_ECHO_ON as c_int,
			msg: text.as_ptr().cast_mut(),
		};
		let mut msg_ptr = &mut msg as *const _;

		let mut responses: *mut PamResponse = ptr::null_mut();

		assert_eq!(
			unsafe { c_callback(1, ptr::null_mut(), &mut responses as *mut *mut _, appdata,) },
			ErrorCode::BUF_ERR.repr(),
			"pam_conv with null `msg` arg returned `left` instead of BUF_ERR"
		);

		assert_eq!(
			unsafe {
				c_callback(
					1,
					&mut msg_ptr as *mut *const PamMessage,
					ptr::null_mut(),
					appdata,
				)
			},
			ErrorCode::BUF_ERR.repr(),
			"pam_conv with null `out_resp` arg returned `left` instead of BUF_ERR"
		);

		assert_eq!(
			unsafe {
				c_callback(
					1,
					&mut msg_ptr as *mut *const _,
					&mut responses as *mut *mut _,
					ptr::null_mut(),
				)
			},
			ErrorCode::BUF_ERR.repr(),
			"pam_conv with null `appdata_ptr` arg returned `left` instead of BUF_ERR"
		);

		assert_eq!(
			unsafe {
				c_callback(
					-1,
					&mut msg_ptr as *mut *const _,
					&mut responses as *mut *mut _,
					appdata,
				)
			},
			ErrorCode::BUF_ERR.repr(),
			"pam_conv with negative `msg_num` arg returned `left` instead of BUF_ERR"
		);

		// There should be exactly zero message in the log
		let handler: &Conversation = unsafe { &*from_pam_conv(&pam_conv) };
		assert_eq!(
			handler.log.len(),
			0,
			"log contained `left` messages instead of `right`"
		);
	}

	/// Check if `pam_conv` rejects `0` as `num_msg` argument
	///
	/// This is not required by the standard, but our own policy, to keep this
	/// case defined.
	#[test]
	fn test_zero_num() {
		let pam_conv = into_pam_conv(make_handler());
		let c_callback = pam_conv.conv.unwrap();
		let appdata = pam_conv.appdata_ptr;

		let mut msg = PamMessage {
			msg_style: pam_sys::PAM_PROMPT_ECHO_ON as c_int,
			msg: ptr::null_mut(),
		};
		let mut msg_ptr = &mut msg as *const _;

		let mut responses: *mut PamResponse = ptr::null_mut();

		// zero `msg_num` should fail
		assert_eq!(
			unsafe {
				c_callback(
					0,
					&mut msg_ptr as *mut *const _,
					&mut responses as *mut *mut _,
					appdata,
				)
			},
			ErrorCode::BUF_ERR.repr(),
			"pam_conv with zero `msg_num` arg returned `left` instead of BUF_ERR"
		);

		// There should be exactly zero message in the log
		let handler: &Conversation = unsafe { &*from_pam_conv(&pam_conv) };
		assert_eq!(
			handler.log.len(),
			0,
			"log contained `left` messages instead of `right`"
		);
	}

	/// Check if `pam_conv` correctly answers a prompt
	fn test_prompt(style: c_int, prompt: &str, expected: &str) {
		let pam_conv = into_pam_conv(make_handler());
		let c_callback = pam_conv.conv.unwrap();
		let appdata = pam_conv.appdata_ptr;

		let text = CString::new(prompt).unwrap();
		let mut msg = PamMessage {
			msg_style: style as c_int,
			msg: text.as_ptr(),
		};
		let mut msg_ptr = &mut msg as *const _;

		let mut responses: *mut PamResponse = ptr::null_mut();

		let code = unsafe {
			c_callback(
				1,
				&mut msg_ptr as *mut *const _,
				&mut responses as *mut *mut _,
				appdata,
			)
		};
		assert_eq!(
			code,
			pam_sys::PAM_SUCCESS as c_int,
			"pam_conv failed with error code `left`"
		);

		assert!(
			!responses.is_null(),
			"response is still null after conversation"
		);

		assert_eq!(
			unsafe { (*responses).resp_retcode },
			0,
			"retcode in response is `left` instead of 0"
		);

		let response = unsafe { CStr::from_ptr((*responses).resp) };

		assert_eq!(
			response,
			CString::new(expected).unwrap().as_c_str(),
			"response contained `left` instead of expected `right`"
		);

		unsafe {
			free((*responses).resp as *mut _);
			free(responses as *mut _);
		}

		// There should be exactly zero message in the log
		let handler: &Conversation = unsafe { &*from_pam_conv(&pam_conv) };
		assert_eq!(
			handler.log.len(),
			0,
			"log contained `left` messages instead of `right`"
		);
	}

	/// Check if `pam_conv` correctly handles an error from the conversation handler
	#[test]
	fn test_prompt_err() {
		let pam_conv = into_pam_conv(Box::new(NullConversation::new()));
		let c_callback = pam_conv.conv.unwrap();
		let appdata = pam_conv.appdata_ptr;

		let text = c"";
		let mut msg = PamMessage {
			msg_style: pam_sys::PAM_PROMPT_ECHO_OFF as c_int,
			msg: text.as_ptr().cast_mut(),
		};
		let mut msg_ptr = &mut msg as *const _;

		let mut responses: *mut PamResponse = ptr::null_mut();

		let code = unsafe {
			c_callback(
				1,
				&mut msg_ptr as *mut *const _,
				&mut responses as *mut *mut _,
				appdata,
			)
		};
		assert_eq!(
			code,
			ErrorCode::CONV_ERR.repr(),
			"pam_conv failed with error code `left`"
		);

		assert!(
			responses.is_null(),
			"response is not null after conversation with error"
		);
	}

	/// Check if `pam_conv` correctly answers an echoing prompt
	#[test]
	fn test_prompt_echo_on() {
		test_prompt(pam_sys::PAM_PROMPT_ECHO_ON, "username? ", "test usër")
	}

	/// Check if `pam_conv` correctly answers a secret prompt
	#[test]
	fn test_prompt_echo_off() {
		test_prompt(pam_sys::PAM_PROMPT_ECHO_OFF, "password? ", "paßword")
	}

	/// Check if `pam_conv` correctly answers a radio prompt (Linxu specific)
	#[test]
	#[cfg(target_os = "linux")]
	fn test_prompt_radio() {
		test_prompt(pam_sys::PAM_RADIO_TYPE, "no? ", "no")
	}

	/// Check if `pam_conv` correctly handles a info/error message
	fn test_output_msg(style: c_int, text: Option<&str>) -> LogEntry {
		let pam_conv = into_pam_conv(make_handler());
		let c_callback = pam_conv.conv.unwrap();
		let appdata = pam_conv.appdata_ptr;

		let c_text = CString::new(text.unwrap_or("")).unwrap();
		let mut msg = PamMessage {
			msg_style: style as c_int,
			msg: match text {
				Some(_) => c_text.as_ptr(),
				None => ptr::null(),
			},
		};
		let mut msg_ptr = &mut msg as *const _;

		let mut responses: *mut PamResponse = ptr::null_mut();

		let code = unsafe {
			c_callback(
				1,
				&mut msg_ptr as *mut *const _,
				&mut responses as *mut *mut _,
				appdata,
			)
		};
		assert_eq!(
			code,
			pam_sys::PAM_SUCCESS as c_int,
			"pam_conv failed with error code `left`"
		);

		assert!(
			!responses.is_null(),
			"response is still null after conversation"
		);

		assert_eq!(
			unsafe { (*responses).resp_retcode },
			0,
			"retcode in response is `left` instead of 0"
		);

		assert_eq!(
			unsafe { (*responses).resp },
			ptr::null_mut(),
			"response text is non-null after output-only conversation"
		);

		unsafe {
			free(responses as *mut _);
		}

		let handler: &mut Conversation = unsafe { &mut *from_pam_conv(&pam_conv) };
		// There should be exactly one message in the log
		assert_eq!(
			handler.log.len(),
			1,
			"log contained `left` messages instead of `right`"
		);

		let result = handler.log[0].clone();
		// Check if clearing works
		handler.clear_log();
		assert_eq!(handler.log.len(), 0, "log could not be emptied");
		result
	}

	/// Check if `pam_conv` correctly transmits an error message
	#[test]
	fn test_error_msg() {
		const MSG: &str = "test error öäüß";
		let logentry = test_output_msg(pam_sys::PAM_ERROR_MSG, Some(MSG));
		if let LogEntry::Error(msg) = logentry {
			assert_eq!(
				msg.to_string_lossy(),
				MSG,
				"log contained unexpected message `left`"
			);
		} else {
			panic!("log contained unexpected message type");
		}
	}

	/// Check if `pam_conv` correctly transmits an info message
	#[test]
	fn test_info_msg() {
		const MSG: &str = "test info äöüß";
		let logentry = test_output_msg(pam_sys::PAM_TEXT_INFO, Some(MSG));
		if let LogEntry::Info(msg) = logentry {
			assert_eq!(
				msg.to_string_lossy(),
				MSG,
				"log contained unexpected message `left`"
			);
		} else {
			panic!("log contained unexpected message type");
		}
	}

	/// Check if a null pointer is safely converted into an empty string
	#[test]
	fn test_null_msg() {
		let logentry = test_output_msg(pam_sys::PAM_TEXT_INFO, None);
		if let LogEntry::Info(msg) = logentry {
			assert_eq!(
				msg.to_string_lossy(),
				"",
				"log contained unexpected message `left`"
			);
		} else {
			panic!("log contained unexpected message type");
		}
	}

	/// Check if a unknown message type produces a conversation error
	#[test]
	#[should_panic(expected = "pam_conv failed with error code `left`")]
	fn test_inval_msg() {
		test_output_msg(65535, None);
	}

	/// Check if `pam_conv` correctly handles a binary message
	#[test]
	#[cfg(target_os = "linux")]
	fn test_binary() {
		let pam_conv = into_pam_conv(make_handler());
		let c_callback = pam_conv.conv.unwrap();
		let appdata = pam_conv.appdata_ptr;

		let buffer: Vec<u8> = vec![0, 0, 0, 6, 0xFF, 0x42];

		let msg = PamMessage {
			msg_style: pam_sys::PAM_BINARY_PROMPT as c_int,
			msg: buffer.as_ptr() as *const _,
		};
		let mut msg_ptr = &msg as *const _;

		let mut responses: *mut PamResponse = ptr::null_mut();

		let code = unsafe {
			c_callback(
				1,
				&mut msg_ptr as *mut *const _,
				&mut responses as *mut *mut _,
				appdata,
			)
		};

		assert_eq!(
			code,
			pam_sys::PAM_CONV_ERR as c_int,
			"pam_conv returned unexpected error code `left`"
		);
	}

	/// Handler that answers prompts and counts `conversation_failed` calls.
	struct Recorder {
		failed: u32,
		fail_echo_off: bool,
	}

	impl ConversationHandler for Recorder {
		fn prompt_echo_on(&mut self, _: &CStr) -> Result<CString, ErrorCode> {
			Ok(c"user".to_owned())
		}
		fn prompt_echo_off(&mut self, _: &CStr) -> Result<CString, ErrorCode> {
			if self.fail_echo_off {
				Err(ErrorCode::CONV_AGAIN)
			} else {
				Ok(c"secret".to_owned())
			}
		}
		fn text_info(&mut self, _: &CStr) {}
		fn error_msg(&mut self, _: &CStr) {}
		fn conversation_failed(&mut self) {
			self.failed += 1;
		}
	}

	fn run_batch(styles: &[c_int], fail_echo_off: bool) -> (c_int, u32, bool) {
		let pam_conv = into_pam_conv(Box::new(Recorder {
			failed: 0,
			fail_echo_off,
		}));
		let text = c"prompt";
		let msgs: Vec<PamMessage> = styles
			.iter()
			.map(|&msg_style| PamMessage {
				msg_style,
				msg: text.as_ptr().cast_mut(),
			})
			.collect();
		let mut ptrs: Vec<*const PamMessage> = msgs.iter().map(|m| m as *const _).collect();
		let mut responses: *mut PamResponse = ptr::null_mut();
		let code = unsafe {
			(pam_conv.conv.unwrap())(
				styles.len() as c_int,
				ptrs.as_mut_ptr(),
				&mut responses,
				pam_conv.appdata_ptr,
			)
		};
		let handler = unsafe { Box::from_raw(from_pam_conv::<Recorder>(&pam_conv)) };
		let have_responses = !responses.is_null();
		if have_responses {
			for i in 0..styles.len() {
				unsafe { free((*responses.add(i)).resp.cast()) };
			}
			unsafe { free(responses.cast()) };
		}
		(code, handler.failed, have_responses)
	}

	#[test]
	fn test_failed_after_unsupported_style() {
		let (code, failed, out) =
			run_batch(&[pam_sys::PAM_PROMPT_ECHO_OFF as c_int, 0x7fff], false);
		assert_eq!(code, ErrorCode::CONV_ERR.repr());
		assert_eq!(failed, 1);
		assert!(!out, "no responses may be handed to PAM on failure");
	}

	#[test]
	#[cfg(not(target_os = "solaris"))]
	fn test_failed_on_null_message_entry() {
		let pam_conv = into_pam_conv(Box::new(Recorder {
			failed: 0,
			fail_echo_off: false,
		}));
		let msg = PamMessage {
			msg_style: pam_sys::PAM_PROMPT_ECHO_ON as c_int,
			msg: c"prompt".as_ptr().cast_mut(),
		};
		// A valid entry followed by a null entry.
		let mut ptrs: [*const PamMessage; 2] = [&msg, ptr::null()];
		let mut responses: *mut PamResponse = ptr::null_mut();
		let code = unsafe {
			(pam_conv.conv.unwrap())(2, ptrs.as_mut_ptr(), &mut responses, pam_conv.appdata_ptr)
		};
		let handler = unsafe { Box::from_raw(from_pam_conv::<Recorder>(&pam_conv)) };
		assert_eq!(code, ErrorCode::CONV_ERR.repr());
		assert_eq!(handler.failed, 1);
		assert!(responses.is_null(), "no responses may be handed to PAM");
	}

	#[test]
	fn test_failed_on_invalid_arguments() {
		let pam_conv = into_pam_conv(Box::new(Recorder {
			failed: 0,
			fail_echo_off: false,
		}));
		let c_callback = pam_conv.conv.unwrap();
		let mut responses: *mut PamResponse = ptr::null_mut();
		// Null `msg`, negative count, null `out_resp`
		let code = unsafe { c_callback(1, ptr::null_mut(), &mut responses, pam_conv.appdata_ptr) };
		assert_eq!(code, ErrorCode::BUF_ERR.repr());
		let code = unsafe { c_callback(-1, ptr::null_mut(), &mut responses, pam_conv.appdata_ptr) };
		assert_eq!(code, ErrorCode::BUF_ERR.repr());
		let code = unsafe { c_callback(1, ptr::null_mut(), ptr::null_mut(), pam_conv.appdata_ptr) };
		assert_eq!(code, ErrorCode::BUF_ERR.repr());
		// Null appdata: no handler to notify, must not crash
		let code = unsafe { c_callback(1, ptr::null_mut(), &mut responses, ptr::null_mut()) };
		assert_eq!(code, ErrorCode::BUF_ERR.repr());
		let handler = unsafe { Box::from_raw(from_pam_conv::<Recorder>(&pam_conv)) };
		assert_eq!(handler.failed, 3);
	}

	#[test]
	fn test_failed_on_handler_error() {
		let (code, failed, out) = run_batch(&[pam_sys::PAM_PROMPT_ECHO_OFF as c_int], true);
		assert_eq!(code, ErrorCode::CONV_AGAIN.repr());
		assert_eq!(failed, 1);
		assert!(!out);
	}

	#[test]
	fn test_not_failed_on_success() {
		let (code, failed, out) = run_batch(&[pam_sys::PAM_PROMPT_ECHO_ON as c_int], false);
		assert_eq!(code, pam_sys::PAM_SUCCESS as c_int);
		assert_eq!(failed, 0);
		assert!(out);
	}

	#[test]
	fn test_failed_on_copy_failure() {
		crate::resp_buf::FAIL_STRDUP.with(|f| f.set(true));
		let (code, failed, out) = run_batch(&[pam_sys::PAM_PROMPT_ECHO_ON as c_int], false);
		crate::resp_buf::FAIL_STRDUP.with(|f| f.set(false));
		assert_eq!(code, ErrorCode::BUF_ERR.repr());
		assert_eq!(failed, 1);
		assert!(!out);
	}
}
