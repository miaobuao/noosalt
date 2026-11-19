macro_rules! test_cases {
    ($test:ident { $($case:ident: ($($argument:expr),* $(,)?)),+ $(,)? }) => {
        mod $test {
            $(
                #[cfg_attr(target_arch = "wasm32", wasm_bindgen_test::wasm_bindgen_test)]
                #[cfg_attr(not(target_arch = "wasm32"), test)]
                fn $case() {
                    super::$test($($argument),*);
                }
            )+
        }
    };
}

pub(crate) use test_cases;
