fn main() {
    println!("cargo:rerun-if-env-changed=NANOCELL_GIT_SHA");
    println!("cargo:rerun-if-env-changed=GITHUB_SHA");

    if let Ok(target) = std::env::var("TARGET") {
        println!("cargo:rustc-env=NANOCELL_BUILD_TARGET={target}");
    }
    if let Ok(profile) = std::env::var("PROFILE") {
        println!("cargo:rustc-env=NANOCELL_BUILD_PROFILE={profile}");
    }
    if let Some(sha) = std::env::var("NANOCELL_GIT_SHA")
        .ok()
        .or_else(|| std::env::var("GITHUB_SHA").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    {
        println!("cargo:rustc-env=NANOCELL_BUILD_GIT_SHA={sha}");
    }
}
