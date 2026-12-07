import argparse
import io
from pathlib import Path
import re
import sys
import tokenize


def collapse(text):
    return re.sub(r'\n(?:[ \t]*\n)+', '\n\n', text).lstrip('\n')


def strip_python(source):
    lines = source.splitlines(keepends=True)
    cuts = {}
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        if token.type == tokenize.COMMENT:
            row, column = token.start
            if lines[row - 1][:column].strip():
                cuts[row] = column
    kept = []
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith('#'):
            continue
        if number in cuts:
            line = line[:cuts[number]].rstrip() + ('\n' if line.endswith('\n') else '')
        kept.append(line)
    return collapse(''.join(kept))


def strip_cpp(source):
    out, index, size = [], 0, len(source)
    while index < size:
        char = source[index]
        if char in '"\'':
            end = index + 1
            while end < size and source[end] != char:
                end += 2 if source[end] == '\\' else 1
            out.append(source[index:end + 1])
            index = end + 1
        elif source.startswith('R"', index) and (index == 0 or not (source[index - 1].isalnum() or source[index - 1] == '_')):
            opening = source.index('(', index)
            delimiter = source[index + 2:opening]
            end = source.index(')' + delimiter + '"', opening) + len(delimiter) + 2
            out.append(source[index:end])
            index = end
        elif source.startswith('//', index):
            end = source.find('\n', index)
            index = size if end < 0 else end
        elif source.startswith('/*', index):
            end = source.index('*/', index) + 2
            out.append('\n' * source.count('\n', index, end))
            index = end
        else:
            out.append(char)
            index += 1
    kept = []
    for line, original in zip(''.join(out).split('\n'), source.split('\n')):
        if line.strip() == '' and original.strip() != '':
            continue
        kept.append(line.rstrip())
    return collapse('\n'.join(kept))


def strip(path, source):
    if path.suffix == '.py':
        return strip_python(source)
    if path.suffix in ('.c', '.cpp', '.h'):
        return strip_cpp(source)
    raise ValueError('Unsupported file type: ' + path.name)


def main():
    parser = argparse.ArgumentParser(description='Remove comments the way the published Nito sources are made from the Nito source.')
    parser.add_argument('file', type=Path)
    args = parser.parse_args()
    sys.stdout.write(strip(args.file, args.file.read_text(encoding='utf-8')))


if __name__ == '__main__':
    main()
