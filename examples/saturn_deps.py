"""Generate dependency list for c and pas libraries."""

import csv
from pathlib import Path
from typing import TYPE_CHECKING

from n32dis.n32.loader.aof.area import CodeImport, Import
from n32dis.n32.loader.aof.symbol import CodeSymbol, SymbolBase
from n32dis.n32.loader.aoffile import AOFFile

if TYPE_CHECKING:
    from n32dis.n32.loader.aof.module import Module


def main() -> None:
    """Dump all imports and exports for libraries."""
    root: Path = Path(__file__).parent
    out_dir: Path = root / "out" / "saturn"
    out_dir.mkdir(parents=True, exist_ok=True)

    in_files: list[str] = ["saturn.aof", "bbclibf.aof", "fmath.aof", "c.lib", "Pas.lib", "Panos.lib"]

    data: bytearray = bytearray()
    for f in in_files:
        with (root / f).open("rb") as fh:
            data.extend(fh.read())

    aof: AOFFile = AOFFile(data=bytes(data))

    export: dict[str, str] = {}
    export_name: dict[str, str] = {}
    exportc: dict[str, str] = {}
    exportc_name: dict[str, str] = {}

    name: str
    mod: Module
    fieldnames: list[str]
    with (out_dir / "exports.csv").open("w", newline="") as fh:
        fieldnames = ["module", "type", "name"]
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()

        for mod in aof.modules.values():
            name = mod.name
            sym: SymbolBase
            for sym in mod.symbols.values():
                if sym.match_name in export or sym.match_name in exportc:
                    print(f"Duplicate symbol: {name}.{sym.match_name}")
                    continue
                if isinstance(sym, CodeSymbol):
                    exportc_name[sym.name] = sym.name
                    exportc_name[sym.match_name] = sym.name
                    exportc[sym.name] = name
                    exportc[sym.match_name] = name
                    w.writerow({"module": name, "type": "EXPORTC", "name": sym.name})
                else:
                    export_name[sym.name] = sym.name
                    export_name[sym.match_name] = sym.name
                    export[sym.name] = name
                    export[sym.match_name] = name
                    w.writerow({"module": name, "type": "EXPORT", "name": sym.name})
            w.writerow({})

    with (out_dir / "imports.csv").open("w", newline="") as fh:
        fieldnames = ["module", "type", "mod", "name"]
        w = csv.DictWriter(fh, fieldnames=fieldnames)
        w.writeheader()

        for mod in aof.modules.values():
            name = mod.name
            imp: Import
            for imp in mod.imports.values():
                imp_module: str
                imp_name: str
                if isinstance(imp, CodeImport):
                    imp_name = imp.symbol
                    imp_module = imp.module
                    if imp_name not in exportc:
                        print(f"Undefined symbol: {imp_name}")
                    else:
                        imp_name = exportc_name[imp_name]
                        if not imp_module:
                            imp_module = exportc[imp_name]
                        if imp_module != exportc[imp_name]:
                            print(f"Module mismatch for symbol : {imp_module}.{imp_name} != {exportc[imp_name]}")
                    w.writerow({"module": name, "type": "IMPORTC", "mod": imp_module, "name": imp_name})
                else:
                    imp_name = imp.symbol
                    imp_module = imp.module
                    if imp_name not in export:
                        print(f"Undefined symbol: {imp_name}")
                    else:
                        imp_name = export_name[imp_name]
                        if not imp_module:
                            imp_module = export[imp_name]
                        if imp_module != export[imp_name]:
                            print(f"Module mismatch for symbol : {imp_module}.{imp_name} != {export[imp_name]}")
                    w.writerow({"module": name, "type": "IMPORT", "mod": imp_module, "name": imp_name})
            w.writerow({})


if __name__ == "__main__":
    main()
