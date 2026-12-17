"""Algorithm 3: Client query parsing, one qt, candidate filtering and plan F.

F is a declarative plan, never executable Python/pickle. Supported computation:
conjunctions, projections, equijoins, grouping, Count/Sum/Avg/Min/Max and
SUM of two integer columns multiplied after decryption. All row
collections below belong to this query only and are discarded on return.
"""
from __future__ import annotations

import itertools
import re
from decimal import Decimal, localcontext

from .domain import TextDomain, encode_decimal


_NUMBER = r'[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?'
_IDENTIFIER = r'[A-Za-z_][A-Za-z_0-9]*(?:\.[A-Za-z_][A-Za-z_0-9]*)?'
_STRING = r"'(?:[^']|'')*'"
_SQL_TOKEN = re.compile(r'\s*(' + '|'.join((_IDENTIFIER, _NUMBER, _STRING, r'<=|>=|!=|<>|[(),*=<>;]')) + ')')


def _scale(domains, ref):
    return domains[bytes.fromhex(ref['table_id'])][ref['column']].scale if domains else 0


def _check_arguments(domain, op, args):
    if domain is not None and not domain.filterable:
        raise ValueError(f"{domain.column}: column has no filter index")
    if isinstance(domain, TextDomain) or (domain is None and any(isinstance(v, str) for v in args)):
        if op not in ('=', '=='):
            raise ValueError("text columns support equality only")
        if domain is not None:
            domain.check_value(args[0])
    elif any(type(v) is not int for v in args):
        raise TypeError("query values must match the declared column type")


def canonical_capabilities(capabilities):
    """qtk is a set: duplicate clauses and BRC traversal order are not sent."""
    unique={}
    for cap in capabilities:
        key=(cap.c,cap.domain_size,tuple((n.lo,n.hi,n.seed) for n in cap.ck.nodes))
        unique[key]=cap
    return tuple(unique[key] for key in sorted(unique))


def prepare(schemas, where=(), select=None, aggregates=None, group_by=(), joins=(), distinct=False,
            *, domains=None):
    """Client-side translation into F and basic queries (public schema only)."""
    schemas = list(schemas)
    by_name = {s.table_name: s for s in schemas}
    if not schemas or len(by_name) != len(schemas):
        raise ValueError("query needs distinct source tables")

    def reference(value):
        if isinstance(value, str):
            if '.' in value:
                name, column = value.split('.', 1)
                schema = by_name[name]
            elif len(schemas) == 1:
                schema, column = schemas[0], value
            else:
                raise ValueError("qualify columns in a multi-table query")
        else:
            name, column = value
            schema = by_name[name.table_name if hasattr(name, 'table_name') else name]
        if column not in schema.columns:
            raise ValueError("unknown query column")
        return dict(table_id=schema.table_id.hex(), column=column)

    predicates = []
    for item in where:
        column, op, *args = item
        ref = reference(column)
        if op.lower() == 'between':
            if len(args) != 2:
                raise ValueError("between requires two bounds")
        elif op not in ('=', '==', '!=', '<', '<=', '>', '>=') or len(args) != 1:
            raise ValueError("unsupported predicate")
        domain = domains[bytes.fromhex(ref['table_id'])][ref['column']] if domains else None
        if domain is not None and domain.scale:
            if any(isinstance(v, str) for v in args):
                raise TypeError("decimal predicates require numeric literals")
            args = [encode_decimal(v, domain.scale) for v in args]
        _check_arguments(domain, op, args)
        predicates.append(dict(ref, op=op.lower(), args=args))
    if select is None and len(schemas)>1 and not aggregates:
        select=[s.table_name+'.'+c for s in schemas for c in s.columns]
    selections = None if select is None else [dict(reference(c), alias=c if isinstance(c,str) else c[1]) for c in select]
    aggregate_plan = []
    for alias, (op, column) in (aggregates or {}).items():
        if not isinstance(alias, str) or not alias or op.lower() not in ('count','sum','avg','min','max'):
            raise ValueError("unsupported aggregate")
        if isinstance(column, dict):
            if (op.lower() != 'sum' or set(column) != {'mul'}
                    or not isinstance(column['mul'], (list, tuple)) or len(column['mul']) != 2):
                raise ValueError("only SUM of two columns supports multiplication")
            ref = dict(op='mul', left=reference(column['mul'][0]), right=reference(column['mul'][1]))
        else:
            ref = None if column == '*' and op.lower() == 'count' else reference(column)
        aggregate_plan.append(dict(alias=alias, op=op.lower(), field=ref))
    plan = dict(sources=[s.table_id.hex() for s in schemas],
                select=selections, aggregates=aggregate_plan,
                group_by=[dict(reference(c), alias=c if isinstance(c,str) else c[1]) for c in group_by],
                joins=[dict(left=reference(a),right=reference(b)) for a,b in joins], distinct=bool(distinct))
    return plan, predicates


def validate(plan, predicates, worlds):
    if set(plan) != {'sources','select','aggregates','group_by','joins','distinct'}:
        raise ValueError("invalid computation plan fields")
    sources = plan['sources']
    if not sources or len(set(sources)) != len(sources) or any(bytes.fromhex(t) not in worlds for t in sources):
        raise ValueError("unknown or duplicate query source")
    if type(plan['distinct']) is not bool:
        raise ValueError("invalid distinct option")

    def ref(r):
        if r['table_id'] not in sources or r['column'] not in worlds[bytes.fromhex(r['table_id'])].schema.columns:
            raise ValueError("plan references a column outside its sources")
        return worlds[bytes.fromhex(r['table_id'])].enclave._domain(r['column'])

    aliases = []
    for r in (plan['select'] or []) + plan['group_by']:
        ref(r)
        if not isinstance(r['alias'],str) or not r['alias']:
            raise ValueError("invalid projection alias")
    for a in plan['aggregates']:
        if a['op'] not in ('count','sum','avg','min','max') or not isinstance(a['alias'],str):
            raise ValueError("invalid aggregate")
        field = a['field']
        if isinstance(field, dict) and 'op' in field:
            if a['op'] != 'sum' or set(field) != {'op','left','right'} or field['op'] != 'mul':
                raise ValueError("invalid aggregate expression")
            for operand in (field['left'], field['right']):
                if not isinstance(operand, dict) or set(operand) != {'table_id','column'}:
                    raise ValueError("multiplication requires two column references")
                if isinstance(ref(operand), TextDomain):
                    raise ValueError("SUM requires numeric operands")
        elif field is not None:
            if isinstance(ref(field), TextDomain) and a['op'] != 'count':
                raise ValueError(f"{a['op'].upper()} requires a numeric column")
        elif a['op'] != 'count': raise ValueError("only Count accepts *")
        aliases.append(a['alias'])
    aliases += [r['alias'] for r in plan['group_by']]
    if len(set(aliases)) != len(aliases): raise ValueError("duplicate result aliases")
    if plan['select'] is not None and len({r['alias'] for r in plan['select']}) != len(plan['select']):
        raise ValueError("duplicate projection aliases")
    if plan['aggregates'] and plan['select'] is not None:
        raise ValueError("use group_by for aggregate grouping columns")
    if plan['group_by'] and not plan['aggregates']:
        raise ValueError("group_by requires aggregate output")
    for j in plan['joins']:
        if isinstance(ref(j['left']), TextDomain) != isinstance(ref(j['right']), TextDomain):
            raise ValueError("text joins require two text columns")
    for p in predicates:
        domain = ref(p)
        if p['op'] not in ('=','==','!=','<','<=','>','>=','between'):
            raise ValueError("invalid predicate operator")
        if len(p['args']) != (2 if p['op']=='between' else 1):
            raise ValueError("invalid predicate values")
        _check_arguments(domain, p['op'], p['args'])
    return sources


def bounds(domain, predicate):
    op, args = predicate['op'], predicate['args']
    value = args[0]
    if op == 'between':
        return domain.check_range(*args)
    if op in ('=','=='):
        domain.check_value(value); return value,value
    if not domain.indexed:
        raise ValueError("non-range column supports equality only")
    lo, hi = domain.lo, domain.hi
    if op == '>': lo = max(lo, value+1)
    elif op == '>=': lo = max(lo, value)
    elif op == '<': hi = min(hi, value-1)
    elif op == '<=': hi = min(hi, value)
    # != retrieves the domain, then evaluates the exact predicate inside st.
    return (lo,hi) if lo <= hi else None


def matches(row, p):
    value, args, op = row[p['column']], p['args'], p['op']
    if op in ('=','=='): return value == args[0]
    if op == '!=': return value != args[0]
    if op == '<': return value < args[0]
    if op == '<=': return value <= args[0]
    if op == '>': return value > args[0]
    if op == '>=': return value >= args[0]
    return args[0] <= value <= args[1]


def query_ranges(basic_queries, worlds):
    """Normalize same-column conjunctions before BRC, without examining rows.

    Keep every original domain/type check. Different columns still use the
    paper's candidate union; exact predicates remain in Enclave computation F.
    """
    ranges = {}
    for q in basic_queries:
        if type(q['f']) is not int:
            raise TypeError('query capability value must be an integer')
        table_id = q['table_id']
        column = q['column']
        world = worlds[bytes.fromhex(table_id)]
        domain = world.enclave._domain(column)
        if q['op'] == 'all':
            # The primary key is the client's marker for an unfiltered source.
            if not domain.indexed:
                columns = world.enclave.domains
                column = next((c for c in world.schema.columns if columns[c].indexed), None)
                if column is None:
                    raise ValueError('an unfiltered query requires at least one range-indexed column')
                domain = columns[column]
            interval = domain.lo, domain.hi
        else:
            interval = bounds(domain, q)
        key = table_id, column
        if key in ranges:
            f, previous = ranges[key]
            if f != q['f']:
                raise ValueError('inconsistent capability for the same query column')
            if previous is None or interval is None:
                interval = None
            else:
                lo, hi = max(previous[0],interval[0]), min(previous[1],interval[1])
                interval = (lo,hi) if lo <= hi else None
        ranges[key] = q['f'], interval
    return ranges


def compute(plan, rows, domains=None):
    sources = plan['sources']
    if (len(sources) == 1 and not plan['joins'] and not plan['group_by'] and
            len(plan['aggregates']) == 1):
        aggregate = plan['aggregates'][0]
        field = aggregate['field']
        if aggregate['op'] == 'sum' and field and field.get('op') == 'mul':
            from primitive._ggm import sum_product_rows
            return {aggregate['alias']: sum_product_rows(
                rows[sources[0]], field['left']['column'], field['right']['column'])}
    single_table = len(sources) == 1 and not plan['joins']
    if single_table:
        contexts = rows[sources[0]]

        def value(row, ref):
            return row[ref['column']]
    else:
        def value(context, ref):
            return context[ref['table_id']][ref['column']]

        comparisons = []
        for join in plan['joins']:
            left, right = join['left'], join['right']
            places = _scale(domains, left) - _scale(domains, right)
            comparisons.append((left, right, (10**max(0, -places), 10**max(0, places)) if places else None))
        products = (dict(zip(sources, values)) for values in itertools.product(*(rows[t] for t in sources)))
        contexts = (c for c in products if all(
            value(c, left) == value(c, right) if factors is None
            else value(c, left)*factors[0] == value(c, right)*factors[1]
            for left, right, factors in comparisons))

    if plan['aggregates']:
        if plan['group_by']:
            groups = {}
            for context in contexts:
                key = tuple(value(context, r) for r in plan['group_by'])
                groups.setdefault(key, []).append(context)
        else:
            groups = {(): contexts if single_table else list(contexts)}
        output = []
        for key, group in groups.items():
            result = {r['alias']:v for r,v in zip(plan['group_by'],key)}
            for a in plan['aggregates']:
                field = a['field']
                op = a['op']
                if op == 'count':
                    result[a['alias']] = len(group)
                    continue
                if op == 'sum' and field.get('op') == 'mul':
                    result[a['alias']] = (sum(value(c,field['left']) * value(c,field['right'])
                                             for c in group) if group else None)
                    continue
                values = (value(c, field) for c in group)
                if op == 'avg' and group and _scale(domains, field):
                    with localcontext() as ctx:
                        ctx.prec = 28
                        result[a['alias']] = str(Decimal(sum(values)) / len(group))
                    continue
                result[a['alias']] = (
                    None if not group else sum(values) if op == 'sum'
                    else sum(values)/len(group) if op == 'avg'
                    else min(values) if op == 'min' else max(values)
                )
            output.append(result)
        return output if plan['group_by'] else output[0]
    result = []
    seen = set() if plan['distinct'] else None
    for context in contexts:
        if plan['select'] is None:
            if len(sources) == 1:
                row = dict(context if single_table else context[sources[0]])
            else:
                row = {t+'.'+c: v for t, fields in context.items() for c, v in fields.items()}
        else:
            row = {r['alias']:value(context,r) for r in plan['select']}
        if seen is not None:
            key = tuple(row.items())
            if key in seen:
                continue
            seen.add(key)
        result.append(row)
    return result


def decode_decimals(plan, result, domains):
    """Restore decimal units client-side; protocol results stay JSON-safe."""
    if not domains:
        return result
    places = {r['alias']: _scale(domains, r) for r in plan['group_by']}
    for aggregate in plan['aggregates']:
        field = aggregate['field']
        if aggregate['op'] == 'count':
            continue
        if field.get('op') == 'mul':
            scale = _scale(domains, field['left']) + _scale(domains, field['right'])
        else:
            scale = _scale(domains, field)
        places[aggregate['alias']] = scale
    if plan['select'] is not None:
        places.update({r['alias']: _scale(domains, r) for r in plan['select']})
    elif not plan['aggregates']:
        places.update({c: d.scale for c, d in domains[bytes.fromhex(plan['sources'][0])].items()})
    decimal_fields = [(field, scale) for field, scale in places.items() if scale]
    if not decimal_fields:
        return result
    for row in result if isinstance(result, list) else (result,):
        for field, scale in decimal_fields:
            number = row[field]
            if number is not None:
                sign, digits, exponent = Decimal(str(number)).as_tuple()
                row[field] = Decimal((sign, digits, exponent-scale))
    return result


def execute(worlds, host, client_id, seq_u, plan, predicates, basic_queries):
    """Enclave side: validate F/qi, derive ONE qtk, then decrypt/filter/compute."""
    from .roles import SearchToken
    from cryptography.exceptions import InvalidTag
    sources = validate(plan,predicates,worlds)
    if {q['table_id'] for q in basic_queries} != set(sources):
        raise ValueError("basic queries must cover every plan source")
    expected = [dict(table_id=p['table_id'],column=p['column'],op=p['op'],args=p['args']) for p in predicates]
    for t in sources:
        if not any(p['table_id']==t for p in predicates):
            expected.append(dict(table_id=t,column=worlds[bytes.fromhex(t)].schema.primary_key,op='all',args=[]))
    if [{k:v for k,v in q.items() if k!='f'} for q in basic_queries] != expected:
        raise ValueError("basic queries differ from the declared predicates")
    first = worlds[bytes.fromhex(sources[0])].enclave
    first.check_client_sequence(client_id,seq_u,operation='query',advance=False)
    caps = []
    for (table_id, column), (f, interval) in query_ranges(basic_queries,worlds).items():
        enclave = worlds[bytes.fromhex(table_id)].enclave
        if interval is not None:
            caps.extend(enclave.issue_range_token(column,*interval,f=f).capabilities)
    token = SearchToken(canonical_capabilities(caps))
    first.check_client_sequence(client_id,seq_u,operation='query')
    rows = {t:[] for t in sources}
    targets = []
    for t in sources:
        enclave = worlds[bytes.fromhex(t)].enclave
        targets.append((enclave._decrypt_row, enclave._validate_record,
                        tuple(p for p in predicates if p['table_id'] == t), rows[t]))
    from contextlib import closing
    seen = set()
    with closing(host.search_pages(token)) as pages:
        for entries,payloads in pages:
            for entry in entries:
                key = entry.rid,entry.rtk
                if key in seen: continue
                seen.add(key)
                envelope = payloads[entry.rtk]
                for decrypt, validate_row, filters, matched in targets:
                    try:
                        row = decrypt(envelope,expected_rid=entry.rid)
                        validate_row(row)
                    except (ValueError,TypeError,InvalidTag):
                        continue
                    if all(matches(row,p) for p in filters): matched.append(row)
                    break
                else:
                    raise ValueError("candidate does not bind to any requested table")
    needs_scales = plan['joins'] or any(a['op'] == 'avg' for a in plan['aggregates'])
    domains = {bytes.fromhex(t): worlds[bytes.fromhex(t)].enclave.domains
               for t in sources} if needs_scales else None
    result = compute(plan,rows,domains)
    return result


def attach_f(plan, predicates, schema_by_id, f_values):
    """Client constructs qi; no Enclave key, f table or answer is consulted."""
    basic = [dict(p) for p in predicates]
    for t in plan['sources']:
        if not any(p['table_id']==t for p in predicates):
            basic.append(dict(table_id=t,column=schema_by_id[t].primary_key,op='all',args=[]))
    return [dict(q,f=f_values[q['table_id']]) for q in basic]


def parse_sql(sql, schemas, *, domains=None):
    """Parse a SELECT subset, without executing SQL or accepting user code.

    Tables/columns are unquoted identifiers, no aliases for table names. WHERE
    is a conjunction of numeric comparisons/BETWEEN or text equalities. Equijoins and aggregates
    are supported. Unsupported syntax is rejected in full, never approximated.
    """
    if not isinstance(sql,str): raise TypeError('SQL must be text')
    sql = sql.rstrip()
    tokens=[];position=0
    while position<len(sql):
        match=_SQL_TOKEN.match(sql,position)
        if match is None: raise ValueError('unsupported SQL token')
        tokens.append(match[1]);position=match.end()
    if tokens and tokens[-1]==';': tokens.pop()
    cursor=0
    def peek(): return tokens[cursor].upper() if cursor<len(tokens) else None
    def take():
        nonlocal cursor
        if cursor>=len(tokens): raise ValueError('incomplete SQL')
        token=tokens[cursor];cursor+=1;return token
    def need(token):
        if take().upper()!=token: raise ValueError('expected SQL '+token)
    def identifier():
        token=take()
        if not re.fullmatch(_IDENTIFIER,token):
            raise ValueError('expected an identifier')
        return token
    def literal():
        token=take()
        if token.startswith("'"):
            return token[1:-1].replace("''", "'")
        if not re.fullmatch(_NUMBER,token): raise ValueError('expected a numeric or quoted text literal')
        return int(token) if re.fullmatch(r'[+-]?\d+',token) else Decimal(token)
    need('SELECT')
    distinct=False
    if peek()=='DISTINCT':take();distinct=True
    selection=[];aggregates={};star=False
    while True:
        if peek()=='*':take();star=True
        else:
            name=identifier()
            if peek()=='(':
                take();op=name.lower()
                column=take() if peek()=='*' else identifier()
                alias=op+'_'+column.replace('.','_').replace('*','all')
                if column != '*' and peek()=='*':
                    take(); right=identifier()
                    alias += '_times_'+right.replace('.','_')
                    column={'mul': [column, right]}
                need(')')
                if peek()=='AS':take();alias=identifier()
                if alias in aggregates: raise ValueError('duplicate aggregate alias')
                aggregates[alias]=(op,column)
            else:
                alias=name
                if peek()=='AS':take();alias=identifier()
                selection.append((name,alias))
        if peek()!=',':break
        take()
    need('FROM')
    names=[identifier()];joins=[]
    while peek() in (',','JOIN','INNER'):
        kind=take().upper()
        if kind=='INNER':need('JOIN')
        names.append(identifier())
        if kind!=',':
            need('ON');left=identifier();need('=');right=identifier();joins.append((left,right))
    by_name={s.table_name:s for s in schemas}
    if any(name not in by_name for name in names):
        raise ValueError('unknown or unauthorized SQL source')
    where=[]
    if peek()=='WHERE':
        take()
        while True:
            column=identifier();op=take().lower()
            if op=='between':
                lo=literal();need('AND');hi=literal();where.append((column,op,lo,hi))
            else:
                where.append((column,'!=' if op=='<>' else op,literal()))
            if peek()!='AND':break
            take()
    groups=[]
    if peek()=='GROUP':
        take();need('BY')
        while True:
            groups.append(identifier())
            if peek()!=',':break
            take()
    if cursor!=len(tokens): raise ValueError('unsupported trailing SQL clause')
    if star and (selection or aggregates or groups): raise ValueError('unsupported SELECT * combination')
    if not star and not selection and not aggregates: raise ValueError('empty SQL projection')
    if aggregates and set(c for c,_ in selection)!=set(groups):
        raise ValueError('unaggregated SELECT columns must match GROUP BY')
    if groups and not aggregates: raise ValueError('GROUP BY requires aggregate output')
    plan,predicates=prepare([by_name[n] for n in names],where,
        None if star or aggregates else [c for c,_ in selection],aggregates,groups,joins,distinct,
        domains=domains)
    if plan['select'] is not None and not star:
        for ref,(_,alias) in zip(plan['select'],selection):ref['alias']=alias
    alias_by_column=dict(selection)
    for group in plan['group_by']:
        group['alias']=alias_by_column.get(group['alias'],group['alias'])
    return plan,predicates
