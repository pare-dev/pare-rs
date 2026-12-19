use crate::util::normalize;

pub fn process(input: &str) -> String {
    let cleaned = normalize(input);
    format!("ok:{cleaned}")
}
