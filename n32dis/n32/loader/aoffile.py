"""Panos AOF file."""

from pathlib import Path
from typing import override

from n32dis.binstream import BinaryStream
from n32dis.n32.loader.aof.module import Module
from n32dis.n32.loader.aof.util import AOFError

AOF_EXT: str = ".aof"
"""Standard extension for AOF files."""
AOF_FULL_SIG: bytes = b"\x01PbE2"
"""Header bytes for AOF file including HeaderCmd byte."""
BIN_EXT: str = ".bin"
"""Standard extension for BIN files."""


class AOFFile:
    """:class:`AOFFile` file reader."""

    def __init__(
        self,
        *,
        data: bytes | None = None,
        file_path: Path | str | None = None,
        name: str | None = None,
        force_fortran: bool = False,
    ) -> None:
        """Initialise :class:`AOFFile`, optionally providing initial data or file to read from.

        Either data or file_path should be provided, not both.

        :param data: bytes to use as aof content
        :type data: bytes, optional
        :param file_path: filename to read aof content from
        :type file_path: Path | str, optional
        :param name: binary name
        :type name: str, optional
        :param force_fortran: Force Fortran style aof file output
        :type force_fortran: bool, optional
        """
        self.modules: dict[str, Module] = {}
        """Dict of all modules in aof file, keyed by module name."""
        self.name: str | None = None
        """File name."""
        self.fortran_udisp_bug: bool = False
        """When True Fortran udisp bug has been found in aof file."""
        self.force_fortran: bool = force_fortran
        """If True force Fortran style aof file output."""
        if data is not None or file_path is not None:
            self.read(data=data, file_path=file_path, name=name)

    @override
    def __str__(self) -> str:
        return f"AOF modules:{len(self.modules)}"

    def write(self, file_path: Path | str) -> int:
        """Write all modules to single aof file.

        Will write Fortran format if Fortran bug found in aof file, or if force_fortran is True.

        :param file_path: filename to write aof content to
        :type file_path: Path | str
        :return: count of bytes written
        :rtype: int
        """
        if isinstance(file_path, str):
            file_path = Path(file_path)
        assert isinstance(file_path, Path)
        stream: BinaryStream = BinaryStream()
        if self.fortran_udisp_bug or self.force_fortran:
            stream.force_sdisp_write = True
        bytes_written: int = 0
        m: Module
        for m in self.modules.values():
            bytes_written += m.write(stream)
        _ = stream.write_file(file_path)
        return bytes_written

    def split_modules(self, out_path: Path | str) -> None:
        """Write each module in aof file to separate aof file.

        Only modules with at least 1 module will be output. This will skip the header found in Fortran lib files.

        :param out_path: directory to write individual aof files to
        :type out_path: Path | str
        """
        if isinstance(out_path, str):
            out_path = Path(out_path)
        assert isinstance(out_path, Path)
        m: Module
        for m in self.modules.values():
            if len(m.areas) > 0:
                stream: BinaryStream = BinaryStream()
                _ = m.write(stream)
                file_path: Path = out_path / (m.name + AOF_EXT)
                _ = stream.write_file(file_path)

    def write_bin(self, out_path: Path | str) -> None:
        """Write each module in aof file to separate bin file.

        Only modules with at least 1 module will be output. This will skip the header found in Fortran lib files.

        :param out_path: directory to write individual bin files to
        :type out_path: Path | str
        """
        if isinstance(out_path, str):
            out_path = Path(out_path)
        assert isinstance(out_path, Path)
        m: Module
        for m in self.modules.values():
            if len(m.areas) > 0:
                stream: BinaryStream = BinaryStream()
                _ = m.write(stream)
                file_path: Path = out_path / (m.name + BIN_EXT)
                with file_path.open("wb") as file_handle:
                    _ = file_handle.write(m.data)

    def read(self, *, data: bytes | None = None, file_path: Path | str | None = None, name: str | None = None) -> None:
        """Read and parse all modules in aof file.

        Either data or file_path should be provided, not both.
        Will set fortran_udisp_bug if Fortran udisp bug found in aof file.

        :param data: bytes to use as aof content
        :type data: bytes, optional
        :param file_path: filename to read aof content from
        :type file_path: Path | str, optional
        :param name: binary name
        :type name: str, optional
        """
        msg: str
        stream: BinaryStream = BinaryStream(data=data, file_path=file_path)
        if stream.eof():
            msg = "Data empty"
            raise ValueError(msg)
        sig: bytes = stream.peek(len(AOF_FULL_SIG))
        if sig != AOF_FULL_SIG:
            msg = f"Bad aof sig: {sig!r}"
            raise ValueError(msg)
        eof: bool = False
        while not eof:
            cur_module: Module = Module()
            eof = cur_module.read(stream)
            module_name: str = cur_module.name
            if len(module_name) == 0 or len(module_name) > 16:
                module_name = f"module_{len(self.modules)}"
            if module_name in self.modules:
                msg = f"Duplicate module name: {module_name!r}"
                raise AOFError(msg)
            self.modules[module_name] = cur_module
        if stream.oversize_disp_found:
            self.fortran_udisp_bug = True
        if self.name is None:
            if name is not None:
                self.name = name
            elif file_path is not None:
                if isinstance(file_path, str):
                    file_path = Path(file_path)
                self.name = file_path.name

    def parse(self) -> None:
        """Parse all modules in aof file."""
        m: Module
        for m in self.modules.values():
            m.parse()
