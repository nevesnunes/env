# docs

- [TesseractParams](https://github.com/StabRise/spark-pdf/blob/main/TesseractParams.md)

# spacing

```sh
# FIXME: eng+jpn introduces more spaces than jpn
tesseract --oem 1 --psm 6 -c tosp_min_sane_kn_sp=2.8 -l jpn foo.tif stdout
out pdf --oem 1 --psm 6 -c tosp_min_sane_kn_sp=2.8 -l jpn foo.tif out pdf
ocrmypdf --jobs 2 --force-ocr --tesseract-oem 1 --tesseract-pagesegmode 6 --tesseract-config 1.cfg --language jpn foo.pdf out.pdf
```

- [extra space in the result pdf when the input pdf is in Chinese · Issue \#715 · ocrmypdf/OCRmyPDF · GitHub](https://github.com/ocrmypdf/OCRmyPDF/issues/715)
- [Extra spaces in any output except txt for non space delimited languages · Issue \#2702 · tesseract\-ocr/tesseract · GitHub](https://github.com/tesseract-ocr/tesseract/issues/2702)

```
src/api/pdfrenderer.cpp
TessPDFRenderer::AddImage
```
