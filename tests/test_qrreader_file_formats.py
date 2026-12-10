from PyQt6.QtGui import QImage

from electrum.gui.qt.qrreader import load_qr_image_file


def test_qr_file_loader_forces_named_raster_format(tmp_path):
    # SVG content renamed to a supported extension must be decoded as PNG,
    # rather than selected by Qt's content sniffing.
    renamed_svg = tmp_path / 'renamed.svg.png'
    renamed_svg.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>',
        encoding='utf-8',
    )
    assert load_qr_image_file(str(renamed_svg)).isNull()

    unsupported_svg = tmp_path / 'image.svg'
    unsupported_svg.write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="1" height="1"/>',
        encoding='utf-8',
    )
    assert load_qr_image_file(str(unsupported_svg)).isNull()

    source = QImage(4, 4, QImage.Format.Format_RGB32)
    source.fill(0xFFFFFFFF)
    png = tmp_path / 'image.png'
    assert source.save(str(png), b'PNG')
    assert not load_qr_image_file(str(png)).isNull()
