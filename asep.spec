# -*- mode: python ; coding: utf-8 -*-


a = Analysis(
    ['D:/my/rzqiiqmal_/Semester 7/Audit-Sistem-Evaluasi-Proteksi/asep.py'],
    pathex=[],
    binaries=[],
    datas=[('D:/my/rzqiiqmal_/Semester 7/Audit-Sistem-Evaluasi-Proteksi/rules', 'rules')],
    hiddenimports=['yaml', 'bs4', 'httpx'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='asep',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
