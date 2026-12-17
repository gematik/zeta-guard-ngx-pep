/*-
 * #%L
 * libasl
 * %%
 * (C) tech@Spree GmbH, 2026, licensed for gematik GmbH
 * %%
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * *******
 *
 * For additional notes and disclaimer from gematik and in case of changes by gematik find details in the "Readme" file.
 * #L%
 */

//! nginx forks its workers from a master that has already drawn randomness (ASL key
//! generation). These tests fork the test process the same way and check whether parent and
//! child then draw the same values.
//!
//! This is an integration test on purpose: it links `asl` as a normal dependency, so it
//! exercises the production random number generator. Inside the crate's unit tests the
//! generator is replaced by a fixed seed.

use asl::client::generate_handshake_keys;
use rand::Rng;

/// Forks the process and calls `generate_random` once in the child and once in the parent. Returns
/// `(child_result, parent_result)`. Fork copies the memory, including the state of a random
/// number generator, so this mimics an nginx master and a worker forked from it.
fn random_in_child_and_parent(mut generate_random: impl FnMut() -> Vec<u8>) -> (Vec<u8>, Vec<u8>) {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let pid = unsafe { libc::fork() };
    assert!(pid >= 0);
    if pid == 0 {
        // Child: never unwind into the forked copy of the test harness. A panic or a failed
        // write ends the child without output, which the parent sees as EOF.
        let code =
            match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut generate_random)) {
                Ok(buf) => {
                    let len = (buf.len() as u32).to_le_bytes();
                    let ok = unsafe {
                        libc::write(fds[1], len.as_ptr().cast(), len.len()) == len.len() as isize
                            && libc::write(fds[1], buf.as_ptr().cast(), buf.len())
                                == buf.len() as isize
                    };
                    i32::from(!ok)
                }
                Err(_) => 1,
            };
        unsafe { libc::_exit(code) }
    }
    // Parent: with the write end closed, a child that dies without writing yields EOF instead
    // of blocking `read` forever.
    unsafe { libc::close(fds[1]) };
    let parent = generate_random();

    let mut len = [0u8; 4];
    let n = unsafe { libc::read(fds[0], len.as_mut_ptr().cast(), len.len()) };
    let mut child = vec![0u8; u32::from_le_bytes(len) as usize];
    let mut read = 0;
    while n == 4 && read < child.len() {
        let r = unsafe {
            libc::read(
                fds[0],
                child[read..].as_mut_ptr().cast(),
                child.len() - read,
            )
        };
        if r <= 0 {
            break;
        }
        read += r as usize;
    }
    unsafe { libc::close(fds[0]) };
    let mut status = 0;
    unsafe { libc::waitpid(pid, &mut status, 0) };
    assert!(
        n == 4 && read == child.len(),
        "forked child did not deliver its random bytes"
    );
    assert!(
        libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
        "forked child failed"
    );
    (child, parent)
}

/// The generator ASL uses in production must not replay the parent's stream in a forked child.
/// Generates handshake keys (ECDH and ML-KEM) once as the master would, forks, and compares
/// the public keys generated afterwards.
#[test]
fn asl_handshake_keys_differ_after_fork() {
    generate_handshake_keys().expect("master draws before the fork");

    let (child, parent) = random_in_child_and_parent(|| {
        let keys = generate_handshake_keys().expect("handshake keys");
        keys.pk.pqc_pk.as_slice().to_vec()
    });
    assert!(!child.is_empty());
    assert_ne!(child, parent, "worker replays the master's random stream");
}

/// Documents the defect the OS generator replaced: `rand::rng()` (`ThreadRng`) keeps its state
/// in user space and is not reseeded on fork, so the child repeats the parent's stream. If this
/// test starts failing, `ThreadRng` has become fork-safe and the choice of the OS generator
/// should be revisited, not this test silently deleted.
#[test]
fn thread_rng_is_replayed_after_fork() {
    let mut warmup = [0u8; 32];
    rand::rng().fill_bytes(&mut warmup);

    let (child, parent) = random_in_child_and_parent(|| {
        let mut buf = vec![0u8; 32];
        rand::rng().fill_bytes(&mut buf);
        buf
    });
    assert_eq!(child, parent, "ThreadRng no longer replays after fork");
}
