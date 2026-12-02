//! Helper module for safe building of PAM responses

/***********************************************************************
 * (c) 2021-2022 Christoph Grenz <christophg+gitorious @ grenz-bonn.de>*
 *                                                                     *
 * This Source Code Form is subject to the terms of the Mozilla Public *
 * License, v. 2.0. If a copy of the MPL was not distributed with this *
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.            *
 ***********************************************************************/

use crate::error::ErrorCode;
use crate::Result;

use crate::c_box::CBox;
use libc::{c_void, free, strdup};
use pam_sys::pam_response as PamResponse;
use std::ffi::CString;
use std::{mem, ptr, slice};
use zeroize::Zeroize;

#[cfg(test)]
thread_local! {
	/// Test seam: makes the next `strdup` in [`ResponseBuffer::put`] "fail".
	pub(crate) static FAIL_STRDUP: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Overwrites `len` bytes at `ptr` with volatile writes and frees the block.
///
/// # Safety
/// `ptr` must point to a live `malloc`ed block of at least `len` bytes.
unsafe fn wipe_and_free(ptr: *mut c_void, len: usize) {
	unsafe { slice::from_raw_parts_mut(ptr.cast::<u8>(), len) }.zeroize();
	unsafe { free(ptr) };
}

/// Reasonably safe fixed-length buffer for PAM conversation responses.
///
/// Allocates memory that can be freed by C code and, if the responsibility
/// isn't passed (by using `Into<*mut PamResponse>`), deallocates it when it
/// is dropped.
#[derive(Debug)]
pub(crate) struct ResponseBuffer {
	items: CBox<[PamResponse]>,
	/// Allocation size in bytes of each slot's `resp` (string incl. NUL, or
	/// binary incl. 5 byte header), used to wipe before freeing.
	sizes: Vec<usize>,
}

impl ResponseBuffer {
	/// Wipes and frees the response in slot `index`, if any.
	fn clear_slot(&mut self, index: usize) {
		let dest = &mut self.items[index];
		if !dest.resp.is_null() {
			// Sound: the slot was filled by `put`/`put_binary` with a block of `sizes[index]` bytes.
			unsafe { wipe_and_free(dest.resp.cast(), self.sizes[index]) };
			dest.resp = ptr::null_mut();
		}
		self.sizes[index] = 0;
	}
}

impl ResponseBuffer {
	/// Creates a new buffer for `len` PAM conversation responses.
	///
	/// Fails with `Err(BUF_ERR)` if
	/// 1. `len` is non-positive,
	/// 2. `len` is so large, the total allocated memory would exceed [`isize::MAX`],
	/// 3. the memory could not be allocated.
	pub fn new(len: isize) -> Result<Self> {
		match len {
			1..=isize::MAX => {
				#[allow(clippy::cast_sign_loss)]
				let len = len as usize;
				let mut sizes = Vec::new();
				sizes
					.try_reserve_exact(len)
					.map_err(|_| crate::Error::from(ErrorCode::BUF_ERR))?;
				sizes.resize(len, 0);
				let buffer = CBox::<PamResponse>::try_new_zeroed_slice(len)?;
				Ok(Self {
					items: unsafe { buffer.assume_all_init() },
					sizes,
				})
			}
			_ => Err(ErrorCode::BUF_ERR.into()),
		}
	}

	/// Returns the number of elements in the buffer.
	#[allow(unused)]
	pub fn len(&self) -> usize {
		self.items.len()
	}

	/// Returns `false` if the buffer was constructed with a `len` > 0.
	#[allow(unused)]
	pub fn is_empty(&self) -> bool {
		self.items.len() == 0
	}

	/// Iterates over all contained `PamResponse` items.
	#[inline]
	#[allow(unused)]
	pub fn iter(&self) -> slice::Iter<'_, PamResponse> {
		self.into_iter()
	}

	/// Puts a response at the specified index slot.
	///
	/// If the slot was already filled, the previous response is wiped and
	/// freed. The `CString` is wiped after copying.
	///
	/// # Errors
	/// Returns `Err(BUF_ERR)` if the copy could not be allocated. The slot is
	/// left empty in that case.
	///
	/// # Panics
	/// Panics if the index is out of range.
	#[inline]
	pub fn put(&mut self, index: usize, response: Option<CString>) -> Result<()> {
		assert!(index < self.items.len());
		self.clear_slot(index);

		let Some(text) = response else {
			return Ok(());
		};
		// Copy the string so that the pointer can be deallocated with `free()`.
		// `CString::as_ptr()` points to a valid NUL-terminated string.
		let mut bytes = text.into_bytes_with_nul();
		let copy = unsafe { strdup(bytes.as_ptr().cast()) };
		#[cfg(test)]
		let copy = if FAIL_STRDUP.with(std::cell::Cell::get) {
			if !copy.is_null() {
				unsafe { wipe_and_free(copy.cast(), bytes.len()) };
			}
			ptr::null_mut()
		} else {
			copy
		};
		let size = bytes.len();
		bytes.zeroize();
		if copy.is_null() {
			return Err(ErrorCode::BUF_ERR.into());
		}
		self.items[index] = PamResponse {
			resp: copy,
			resp_retcode: 0,
		};
		self.sizes[index] = size;
		Ok(())
	}

	/// Puts a binary response at the specified index slot. (Linux specific, experimental)
	///
	/// If the slot was already filled, the previous response is wiped and freed.
	///
	/// The data is kept in a pseudo-struct `{length: u32, type: u8, data: [u8]}`
	/// in network byte order.
	///
	/// # Errors
	/// Returns `Err(BUF_ERR)` if the response is too large for the length
	/// header or memory could not be allocated. The slot is left empty.
	///
	/// # Panics
	/// Panics if the index is out of range.
	#[inline]
	pub fn put_binary(&mut self, index: usize, response_type: u8, response: &[u8]) -> Result<()> {
		assert!(index < self.items.len());
		let (len, header) = binary_len(response.len())?;
		// Wipe and free the old response if there was already one in this slot
		self.clear_slot(index);

		// Copy the data into a buffer that can be deallocated with `free()`.
		// Sound because zeroed memory is a valid representation for `u8`.
		let mut buffer = unsafe { CBox::<u8>::try_new_zeroed_slice(len)?.assume_all_init() };
		buffer[0..4].copy_from_slice(&header);
		buffer[4] = response_type;
		buffer[5..].copy_from_slice(response);
		self.items[index] = PamResponse {
			resp: CBox::into_raw_unsized(buffer).cast(),
			resp_retcode: 0,
		};
		self.sizes[index] = len;
		Ok(())
	}
}

/// Returns the total size and the BE length header of a binary response with
/// `data_len` payload bytes, or `Err(BUF_ERR)` if it does not fit in a `u32`.
fn binary_len(data_len: usize) -> Result<(usize, [u8; 4])> {
	data_len
		.checked_add(5)
		.and_then(|len| Some((len, u32::try_from(len).ok()?.to_be_bytes())))
		.ok_or_else(|| ErrorCode::BUF_ERR.into())
}

/// Provides read access using `buffer[index]` for convenience and debugging
impl std::ops::Index<usize> for ResponseBuffer {
	type Output = PamResponse;

	#[inline]
	fn index(&self, index: usize) -> &Self::Output {
		assert!(index < self.items.len());
		&self.items[index]
	}
}

/// Provides conversion to slice with `buffer[..]` for convenience
impl std::ops::Index<std::ops::RangeFull> for ResponseBuffer {
	type Output = [PamResponse];

	#[inline]
	fn index(&self, _index: std::ops::RangeFull) -> &Self::Output {
		&self.items[..]
	}
}

/// Provides `for`-loop support for convenience
impl<'a> IntoIterator for &'a ResponseBuffer {
	type Item = &'a PamResponse;
	type IntoIter = std::slice::Iter<'a, PamResponse>;
	fn into_iter(self) -> Self::IntoIter {
		self[..].iter()
	}
}

/// Convert a `ResponseBuffer` into a mutable `PamResponse` array pointer.
///
/// This is mainly used for easy low-level interaction with the PAM
/// framework and the responsibility to call [`libc::free()`] on the
/// array pointer is moved to the caller!
impl From<ResponseBuffer> for *mut PamResponse {
	fn from(mut buf: ResponseBuffer) -> Self {
		let result = (buf.items.as_mut() as *mut [PamResponse]).cast();
		drop(mem::take(&mut buf.sizes));
		mem::forget(buf);
		result
	}
}

/// Destructor freeing the string memory if not moved into a raw pointer
///
/// This prevents memory leaks if the responsibility to free the buffer
/// was not moved to a PAM module.
impl Drop for ResponseBuffer {
	fn drop(&mut self) {
		for index in 0..self.items.len() {
			self.clear_slot(index);
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	fn prepare_test_buffer() -> ResponseBuffer {
		let mut buffer = ResponseBuffer::new(4).unwrap();
		buffer.put(0, Some(c"some response".to_owned())).unwrap();
		buffer.put(1, None).unwrap();
		buffer.put(2, Some(c"some response".to_owned())).unwrap();
		buffer.put(2, Some(c"another response".to_owned())).unwrap();
		buffer.put_binary(3, 1, &[]).unwrap();
		buffer.put_binary(3, 1, &[0, 1, 2]).unwrap();
		buffer
	}

	#[test]
	fn test_len() {
		assert_eq!(ResponseBuffer::new(1).unwrap().len(), 1);
		assert_eq!(ResponseBuffer::new(3).unwrap().len(), 3);
		assert!(!ResponseBuffer::new(3).unwrap().is_empty());
		assert_eq!(ResponseBuffer::new(65535).unwrap().len(), 65535);
		assert_eq!(ResponseBuffer::new(65535).unwrap()[..].len(), 65535);

		assert!(ResponseBuffer::new(0).is_err());
		assert!(ResponseBuffer::new(-1).is_err());
		assert!(ResponseBuffer::new(isize::MAX).is_err());
	}

	#[test]
	fn test_iter() {
		let buffer = prepare_test_buffer();
		for (i, item) in buffer.iter().enumerate() {
			assert_eq!(item.resp_retcode, 0);
			if i == 1 {
				assert!(item.resp.is_null())
			} else {
				assert!(!item.resp.is_null())
			}
		}
	}

	#[test]
	fn test_index() {
		let buffer = prepare_test_buffer();
		assert_eq!(buffer[0].resp_retcode, 0);
		assert!(buffer[1].resp.is_null());
		assert!(!buffer[2].resp.is_null());
	}

	#[test]
	fn test_put_alloc_failure() {
		let mut buffer = ResponseBuffer::new(2).unwrap();
		buffer.put(0, Some(c"old".to_owned())).unwrap();
		FAIL_STRDUP.with(|f| f.set(true));
		let result = buffer.put(0, Some(c"secret".to_owned()));
		FAIL_STRDUP.with(|f| f.set(false));
		assert_eq!(result.unwrap_err().code(), ErrorCode::BUF_ERR);
		// The old response was released and the slot stays empty.
		assert!(buffer[0].resp.is_null());
		assert_eq!(buffer.sizes[0], 0);
	}

	#[test]
	fn test_binary_len_limits() {
		assert_eq!(binary_len(0).unwrap(), (5, [0, 0, 0, 5]));
		assert!(binary_len(u32::MAX as usize - 5).is_ok());
		assert!(binary_len(u32::MAX as usize - 4).is_err());
		assert!(binary_len(usize::MAX).is_err());
	}

	#[test]
	fn test_sizes_tracked() {
		let buffer = prepare_test_buffer();
		assert_eq!(buffer.sizes, [14, 0, 17, 8]);
	}
}
