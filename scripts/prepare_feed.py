"""Translate an authorized, local CSV export to a TraceLens review batch. No uploads."""
import argparse
import csv
import io
import json
import os
from pathlib import Path
import re
import sys
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from tracelens import feeds
from tracelens.tdp import AppError


def convert(source, kind, raw, mapping, demo):
    if kind not in feeds.KINDS or not feeds._identifier(source, 32) or type(demo) is not bool:
        raise ValueError('请选择接入类型、来源代号和工作区类型。')
    if len(raw) > feeds.MAX_BYTES:
        raise ValueError('CSV 文件超过容量限制，请分批处理。')
    reader = csv.reader(io.StringIO(raw.decode('utf-8-sig'), newline=''), strict=True)
    columns = next(reader, [])
    if not columns or len(columns) != len(set(columns)) or not all(columns):
        raise ValueError('CSV 表头为空或重复。')
    required = feeds.REQUIRED[kind] | {'asset_id', 'observed', 'key'}
    allowed = required | feeds.OPTIONAL[kind]
    aliases = {}
    for item in mapping:
        field, sep, column = item.partition('=')
        if not sep or field not in allowed or field in aliases or column not in columns:
            raise ValueError('映射格式为目标字段=原列名，请检查缺失列、字段名称和重复项。')
        aliases[field] = column
    selected = {k: aliases.get(k, k) for k in allowed if aliases.get(k, k) in columns}
    if not required <= selected.keys() or len(set(selected.values())) != len(selected):
        raise ValueError('必填列不完整或同一列被重复映射。')
    records = []
    now = int(time.time())
    for number, row in enumerate(reader, 2):
        if len(row) != len(columns) or len(records) >= feeds.MAX_ROWS:
            raise ValueError(f'第 {number} 行宽度有误或已超过 100 条。')
        supplied = dict(zip(columns, row))
        obj = {k: supplied[v] for k,v in sorted(selected.items()) if k in required or supplied[v]}
        for k in ('observed', 'round'):
            if k in obj:
                if not re.fullmatch('[1-9][0-9]{0,14}', obj[k]):
                    raise ValueError(f'第 {number} 行的时间或轮次无效。')
                obj[k] = int(obj[k])
        try:
            feeds._fields(kind, obj)
        except AppError:
            raise ValueError(f'第 {number} 行不符合字段约定，请核对原始材料。') from None
        if None in feeds._identity(obj, now):
            raise ValueError(f'第 {number} 行的外部键或观测时间无效。')
        records.append(obj)
    body = dict(format=feeds.FORMAT, demo=demo, source=source, kind=kind, records=records)
    result = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    feeds._file(dict(source=source, kind=kind, content=result), demo)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('kind', choices=feeds.KINDS)
    parser.add_argument('source')
    parser.add_argument('input', type=Path)
    parser.add_argument('output', type=Path)
    parser.add_argument('--mode', required=True, choices=('demo','authorized'))
    parser.add_argument('--map', action='append', default=[], metavar='FIELD=COLUMN')
    args = parser.parse_args()
    if args.input.is_symlink() or not args.input.is_file():
        parser.error('请选择本地 CSV 普通文件。')
    try:
        with args.input.open('rb') as stream:
            raw = stream.read(feeds.MAX_BYTES + 1)
        data = convert(args.source,args.kind,raw,args.map,args.mode=='demo')
        with open(args.output, 'x', encoding='utf-8', opener=lambda path, flags: os.open(path, flags, 0o600)) as out:
            out.write(data)
    except (OSError, AppError, csv.Error, ValueError):
        parser.error('转换未完成。请检查文件编码、字段、观测时间及输出目录。输出文件不能覆盖已有文件。')
    print('已生成待预览的接入文件，未同步或提交。')


if __name__ == '__main__':
    main()
