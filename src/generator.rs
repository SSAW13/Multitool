use chacha20::{
    XChaCha20,
    cipher::{KeyIvInit, StreamCipher},
};
use zeroize::Zeroizing;

pub const LENGTH: std::ops::RangeInclusive<usize> = 8..=128;
pub type Secret = Zeroizing<String>;

#[derive(Clone, Copy, PartialEq)]
pub struct Options {
    pub length: usize,
    pub mixed: bool,
    pub digits: bool,
    pub symbols: bool,
    pub cyrillic: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            length: 20,
            mixed: true,
            digits: true,
            symbols: true,
            cyrillic: false,
        }
    }
}

impl Options {
    fn groups(self) -> Vec<&'static str> {
        let mut groups = vec!["abcdefghijklmnopqrstuvwxyz"];
        if self.mixed {
            groups.push("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
        }
        if self.digits {
            groups.push("0123456789");
        }
        if self.symbols {
            groups.push(r##"!"#$%&'()*+,-./:;<=>?@[\]^_`{|}~"##);
        }
        if self.cyrillic {
            groups.push("абвгдеёжзийклмнопрстуфхцчшщъыьэюя");
            if self.mixed {
                groups.push("АБВГДЕЁЖЗИЙКЛМНОПРСТУФХЦЧШЩЪЫЬЭЮЯ");
            }
        }
        groups
    }
}

pub struct Session {
    salt: [u8; 24],
}

impl Session {
    pub fn new() -> Result<Self, getrandom::Error> {
        let mut salt = [0; 24];
        getrandom::fill(&mut salt)?;
        Ok(Self { salt })
    }

    pub fn generate(&self, options: Options) -> Result<Secret, &'static str> {
        if !LENGTH.contains(&options.length) {
            return Err("Допустимая длина от 8 до 128 символов");
        }
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *key).map_err(|_| "ОС не предоставила случайные данные")?;
        Ok(self.sample(options, &key))
    }

    fn sample(&self, options: Options, key: &[u8; 32]) -> Secret {
        // The session salt is the public XChaCha20 nonce. Never reuse a generation key.
        let mut stream = XChaCha20::new(key.into(), (&self.salt).into());
        let groups = options.groups();
        let alphabet: Vec<_> = groups
            .iter()
            .enumerate()
            .flat_map(|(i, group)| group.chars().map(move |c| (c, 1u8 << i)))
            .collect();
        let required = (1u8 << groups.len()) - 1;
        let limit = 256 / alphabet.len() * alphabet.len();
        let mut bytes = Zeroizing::new([0u8; 256]);
        let mut seen = 0;
        let mut count = 0;
        let mut result = Zeroizing::new(String::with_capacity(options.length * 2));
        loop {
            bytes.fill(0);
            stream.apply_keystream(&mut *bytes);
            for &byte in bytes.iter() {
                let index = usize::from(byte);
                if index >= limit {
                    continue;
                }
                let (ch, mask) = alphabet[index % alphabet.len()];
                result.push(ch);
                seen |= mask;
                count += 1;
                if count == options.length {
                    if seen == required {
                        return result;
                    }
                    // Reject the whole candidate to keep valid strings equiprobable.
                    result = Zeroizing::new(String::with_capacity(options.length * 2));
                    count = 0;
                    seen = 0;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn all_combinations_and_lengths() {
        let session = Session::new().unwrap();
        for flags in 0..16 {
            for length in [8, 20, 128] {
                let opts = Options {
                    length,
                    mixed: flags & 1 != 0,
                    digits: flags & 2 != 0,
                    symbols: flags & 4 != 0,
                    cyrillic: flags & 8 != 0,
                };
                let password = session.generate(opts).unwrap();
                assert_eq!(password.chars().count(), length);
                let groups = opts.groups();
                assert!(
                    password
                        .chars()
                        .all(|ch| groups.iter().any(|g| g.contains(ch)))
                );
                assert!(
                    groups
                        .iter()
                        .all(|g| password.chars().any(|ch| g.contains(ch)))
                );
            }
        }
    }
    #[test]
    fn session_salt_and_fresh_keys() {
        let a = Session::new().unwrap();
        let b = Session::new().unwrap();
        assert_ne!(a.salt, b.salt);
        let opts = Options::default();
        assert!(a.sample(opts, &[1; 32]) != b.sample(opts, &[1; 32]));
        assert!(a.generate(opts).unwrap() != a.generate(opts).unwrap());
    }
    #[test]
    fn rejects_invalid_lengths() {
        let session = Session::new().unwrap();
        for length in [0, 7, 129, usize::MAX] {
            assert!(
                session
                    .generate(Options {
                        length,
                        ..Default::default()
                    })
                    .is_err()
            );
        }
    }
}
