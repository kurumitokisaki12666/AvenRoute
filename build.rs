use std::{env, fs, path::PathBuf, process::Command};
fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows")
        || env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("msvc")
    {
        return;
    }
    let out = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let v = env!("CARGO_PKG_VERSION");
    let csv = v.split(['+', '-']).next().unwrap().replace('.', ",");
    let src = out.join("AvenRoute.rc");
    let res = out.join("AvenRoute.res");
    fs::write(
        &src,
        format!(
            r#"
1 VERSIONINFO
FILEVERSION {csv},0
PRODUCTVERSION {csv},0
FILEOS 0x40004
FILETYPE 1
BEGIN
 BLOCK "StringFileInfo"
 BEGIN
 BLOCK "080404B0"
 BEGIN
 VALUE "CompanyName", "AvenRoute\0"
 VALUE "ProductName", "AvenRoute\0"
 VALUE "FileDescription", "AvenRoute\0"
 VALUE "OriginalFilename", "AvenRoute.exe\0"
 VALUE "FileVersion", "{v}\0"
 VALUE "ProductVersion", "{v}\0"
 END
 END
 BLOCK "VarFileInfo"
 BEGIN
 VALUE "Translation", 0x804, 1200
 END
END
"#
        ),
    )
    .unwrap();
    let root = PathBuf::from(env::var_os("ProgramFiles(x86)").unwrap()).join("Windows Kits/10/bin");
    let tool = fs::read_dir(root)
        .unwrap()
        .flatten()
        .map(|d| d.path().join("x64/rc.exe"))
        .filter(|f| f.is_file())
        .max()
        .expect("Windows SDK rc.exe");
    assert!(
        Command::new(tool)
            .arg("/nologo")
            .arg("/fo")
            .arg(&res)
            .arg(src)
            .status()
            .unwrap()
            .success()
    );

    println!("cargo:rustc-link-arg-bin=AvenRoute={}", res.display());
}
