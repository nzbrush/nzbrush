use std::collections::HashMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct NodeId(usize);

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(super) enum PickleNode {
    None,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<NodeId>),
    Tuple(Vec<NodeId>),
    Set(Vec<NodeId>),
    Dict(Vec<(NodeId, NodeId)>),
    Global,
    Object { state: HashMap<String, NodeId> },
}

#[derive(Debug, Default)]
pub(super) struct PickleArena {
    nodes: Vec<PickleNode>,
}

impl PickleArena {
    fn alloc(&mut self, node: PickleNode) -> NodeId {
        let id = NodeId(self.nodes.len());
        self.nodes.push(node);
        id
    }

    pub(super) fn get(&self, id: NodeId) -> Option<&PickleNode> {
        self.nodes.get(id.0)
    }

    fn get_mut(&mut self, id: NodeId) -> Option<&mut PickleNode> {
        self.nodes.get_mut(id.0)
    }

    pub(super) fn as_str(&self, id: NodeId) -> Option<&str> {
        match self.get(id)? {
            PickleNode::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub(super) fn as_u64(&self, id: NodeId) -> Option<u64> {
        match self.get(id)? {
            PickleNode::Int(v) if *v >= 0 => Some(*v as u64),
            _ => None,
        }
    }

    pub(super) fn as_u32(&self, id: NodeId) -> Option<u32> {
        self.as_u64(id).and_then(|v| u32::try_from(v).ok())
    }

    pub(super) fn as_bool(&self, id: NodeId) -> Option<bool> {
        match self.get(id)? {
            PickleNode::Bool(b) => Some(*b),
            PickleNode::Int(v) => Some(*v != 0),
            _ => None,
        }
    }

    pub(super) fn field(&self, id: NodeId, key: &str) -> Option<NodeId> {
        match self.get(id)? {
            PickleNode::Object { state } => state.get(key).copied(),
            PickleNode::Dict(pairs) => pairs.iter().rev().find_map(|(k, v)| {
                if self.as_str(*k) == Some(key) {
                    Some(*v)
                } else {
                    None
                }
            }),
            _ => None,
        }
    }

    pub(super) fn collection_items(&self, id: NodeId) -> Vec<NodeId> {
        match self.get(id) {
            Some(PickleNode::List(items))
            | Some(PickleNode::Tuple(items))
            | Some(PickleNode::Set(items)) => items.clone(),
            Some(PickleNode::Dict(pairs)) => pairs.iter().map(|(_, v)| *v).collect(),
            _ => Vec::new(),
        }
    }
}

fn decode_pickle_signed_le(bytes: &[u8]) -> i64 {
    if bytes.is_empty() {
        return 0;
    }
    let neg = (bytes[bytes.len() - 1] & 0x80) != 0;
    let sign_byte = if neg { 0xFFu8 } else { 0x00u8 };
    if bytes.len() <= 8 {
        let mut buf = [sign_byte; 8];
        buf[..bytes.len()].copy_from_slice(bytes);
        i64::from_le_bytes(buf)
    } else if bytes[8..].iter().all(|&b| b == sign_byte) {
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&bytes[..8]);
        i64::from_le_bytes(buf)
    } else if neg {
        i64::MIN
    } else {
        i64::MAX
    }
}

fn read_exact_slice<'a>(data: &'a [u8], pos: &mut usize, len: usize) -> Option<&'a [u8]> {
    let end = pos.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    let slice = &data[*pos..end];
    *pos = end;
    Some(slice)
}

fn read_u8(data: &[u8], pos: &mut usize) -> Option<u8> {
    let b = *data.get(*pos)?;
    *pos += 1;
    Some(b)
}

fn read_u16_le(data: &[u8], pos: &mut usize) -> Option<u16> {
    let s = read_exact_slice(data, pos, 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_i32_le(data: &[u8], pos: &mut usize) -> Option<i32> {
    let s = read_exact_slice(data, pos, 4)?;
    Some(i32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u32_le(data: &[u8], pos: &mut usize) -> Option<u32> {
    let s = read_exact_slice(data, pos, 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(data: &[u8], pos: &mut usize) -> Option<u64> {
    let s = read_exact_slice(data, pos, 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_f64_be(data: &[u8], pos: &mut usize) -> Option<f64> {
    let s = read_exact_slice(data, pos, 8)?;
    Some(f64::from_be_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_line_slice<'a>(data: &'a [u8], pos: &mut usize) -> Option<&'a [u8]> {
    let start = *pos;
    let rel = data[start..].iter().position(|&b| b == b'\n')?;
    *pos = start + rel + 1;
    Some(&data[start..start + rel])
}

fn merge_state_dict(arena: &mut PickleArena, obj_id: NodeId, dict_id: NodeId) {
    let pairs = match arena.get(dict_id) {
        Some(PickleNode::Dict(pairs)) => pairs.clone(),
        _ => return,
    };
    let mut entries: Vec<(String, NodeId)> = Vec::with_capacity(pairs.len());
    for (k_id, v_id) in pairs {
        if let Some(k) = arena.as_str(k_id) {
            entries.push((k.to_string(), v_id));
        }
    }
    if let Some(PickleNode::Object { state }) = arena.get_mut(obj_id) {
        for (k, v) in entries {
            state.insert(k, v);
        }
    }
}

/// Decode a Python Pickle byte stream (protocols 2–5) into an arena without instantiating
/// external types or executing arbitrary callables.
pub(super) fn decode_pickle(data: &[u8]) -> Option<(PickleArena, NodeId)> {
    const MAX_OPS: usize = 2_000_000;
    let mut arena = PickleArena::default();
    let mut stack: Vec<NodeId> = Vec::with_capacity(64);
    let mut marks: Vec<usize> = Vec::with_capacity(16);
    let mut memo: HashMap<u32, NodeId> = HashMap::new();
    let mut pos = 0usize;
    let mut ops = 0usize;

    while pos < data.len() {
        ops += 1;
        if ops > MAX_OPS {
            return None;
        }
        let op = read_u8(data, &mut pos)?;
        match op {
            // PROTO
            0x80 => {
                let _ver = read_u8(data, &mut pos)?;
            }
            // FRAME (protocol 4+)
            0x95 => {
                let _frame_len = read_u64_le(data, &mut pos)?;
            }
            // STOP '.'
            0x2e => {
                let root = stack.pop()?;
                return Some((arena, root));
            }
            // MARK '('
            0x28 => {
                marks.push(stack.len());
            }
            // POP '0'
            0x30 => {
                if let Some(&m) = marks.last() {
                    if stack.len() == m {
                        marks.pop();
                        continue;
                    }
                }
                stack.pop()?;
            }
            // POP_MARK '1'
            0x31 => {
                let m = marks.pop()?;
                stack.truncate(m);
            }
            // DUP '2'
            0x32 => {
                let top = *stack.last()?;
                stack.push(top);
            }
            // NONE 'N'
            0x4e => {
                let id = arena.alloc(PickleNode::None);
                stack.push(id);
            }
            // NEWTRUE
            0x88 => {
                let id = arena.alloc(PickleNode::Bool(true));
                stack.push(id);
            }
            // NEWFALSE
            0x89 => {
                let id = arena.alloc(PickleNode::Bool(false));
                stack.push(id);
            }
            // BININT1 'K'
            0x4b => {
                let v = read_u8(data, &mut pos)? as i64;
                let id = arena.alloc(PickleNode::Int(v));
                stack.push(id);
            }
            // BININT2 'M'
            0x4d => {
                let v = read_u16_le(data, &mut pos)? as i64;
                let id = arena.alloc(PickleNode::Int(v));
                stack.push(id);
            }
            // BININT 'J'
            0x4a => {
                let v = read_i32_le(data, &mut pos)? as i64;
                let id = arena.alloc(PickleNode::Int(v));
                stack.push(id);
            }
            // LONG1
            0x8a => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Int(decode_pickle_signed_le(slice)));
                stack.push(id);
            }
            // LONG4
            0x8b => {
                let raw_n = read_i32_le(data, &mut pos)?;
                let n = usize::try_from(raw_n).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Int(decode_pickle_signed_le(slice)));
                stack.push(id);
            }
            // BINFLOAT 'G'
            0x47 => {
                let v = read_f64_be(data, &mut pos)?;
                let id = arena.alloc(PickleNode::Float(v));
                stack.push(id);
            }
            // SHORT_BINUNICODE
            0x8c => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // BINUNICODE 'X'
            0x58 => {
                let n = read_u32_le(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // BINUNICODE8
            0x8d => {
                let n = usize::try_from(read_u64_le(data, &mut pos)?).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // SHORT_BINSTRING 'U'
            0x55 => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // BINSTRING 'T'
            0x54 => {
                let raw_n = read_i32_le(data, &mut pos)?;
                let n = usize::try_from(raw_n).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let s = String::from_utf8_lossy(slice).into_owned();
                let id = arena.alloc(PickleNode::Str(s));
                stack.push(id);
            }
            // SHORT_BINBYTES 'C'
            0x43 => {
                let n = read_u8(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Bytes(slice.to_vec()));
                stack.push(id);
            }
            // BINBYTES 'B'
            0x42 => {
                let n = read_u32_le(data, &mut pos)? as usize;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Bytes(slice.to_vec()));
                stack.push(id);
            }
            // BINBYTES8
            0x8e => {
                let n = usize::try_from(read_u64_le(data, &mut pos)?).ok()?;
                let slice = read_exact_slice(data, &mut pos, n)?;
                let id = arena.alloc(PickleNode::Bytes(slice.to_vec()));
                stack.push(id);
            }
            // EMPTY_LIST ']'
            0x5d => {
                let id = arena.alloc(PickleNode::List(Vec::new()));
                stack.push(id);
            }
            // LIST 'l'
            0x6c => {
                let m = marks.pop()?;
                let items: Vec<NodeId> = stack.drain(m..).collect();
                let id = arena.alloc(PickleNode::List(items));
                stack.push(id);
            }
            // APPEND 'a'
            0x61 => {
                let item = stack.pop()?;
                let list_id = *stack.last()?;
                if let Some(PickleNode::List(items)) = arena.get_mut(list_id) {
                    items.push(item);
                }
            }
            // APPENDS 'e'
            0x65 => {
                let m = marks.pop()?;
                let new_items: Vec<NodeId> = stack.drain(m..).collect();
                let list_id = *stack.last()?;
                if let Some(PickleNode::List(items)) = arena.get_mut(list_id) {
                    items.extend(new_items);
                }
            }
            // EMPTY_TUPLE ')'
            0x29 => {
                let id = arena.alloc(PickleNode::Tuple(Vec::new()));
                stack.push(id);
            }
            // TUPLE 't'
            0x74 => {
                let m = marks.pop()?;
                let items: Vec<NodeId> = stack.drain(m..).collect();
                let id = arena.alloc(PickleNode::Tuple(items));
                stack.push(id);
            }
            // TUPLE1
            0x85 => {
                let a = stack.pop()?;
                let id = arena.alloc(PickleNode::Tuple(vec![a]));
                stack.push(id);
            }
            // TUPLE2
            0x86 => {
                let b = stack.pop()?;
                let a = stack.pop()?;
                let id = arena.alloc(PickleNode::Tuple(vec![a, b]));
                stack.push(id);
            }
            // TUPLE3
            0x87 => {
                let c = stack.pop()?;
                let b = stack.pop()?;
                let a = stack.pop()?;
                let id = arena.alloc(PickleNode::Tuple(vec![a, b, c]));
                stack.push(id);
            }
            // EMPTY_DICT '}'
            0x7d => {
                let id = arena.alloc(PickleNode::Dict(Vec::new()));
                stack.push(id);
            }
            // DICT 'd'
            0x64 => {
                let m = marks.pop()?;
                let flat: Vec<NodeId> = stack.drain(m..).collect();
                let mut pairs = Vec::with_capacity(flat.len() / 2);
                for &[k, v] in flat.as_chunks::<2>().0 {
                    pairs.push((k, v));
                }
                let id = arena.alloc(PickleNode::Dict(pairs));
                stack.push(id);
            }
            // SETITEM 's'
            0x73 => {
                let v = stack.pop()?;
                let k = stack.pop()?;
                let dict_id = *stack.last()?;
                if let Some(PickleNode::Dict(pairs)) = arena.get_mut(dict_id) {
                    pairs.push((k, v));
                }
            }
            // SETITEMS 'u'
            0x75 => {
                let m = marks.pop()?;
                let flat: Vec<NodeId> = stack.drain(m..).collect();
                let dict_id = *stack.last()?;
                if let Some(PickleNode::Dict(pairs)) = arena.get_mut(dict_id) {
                    for &[k, v] in flat.as_chunks::<2>().0 {
                        pairs.push((k, v));
                    }
                }
            }
            // EMPTY_SET
            0x8f => {
                let id = arena.alloc(PickleNode::Set(Vec::new()));
                stack.push(id);
            }
            // ADDITEMS
            0x90 => {
                let m = marks.pop()?;
                let new_items: Vec<NodeId> = stack.drain(m..).collect();
                let set_id = *stack.last()?;
                if let Some(PickleNode::Set(items)) = arena.get_mut(set_id) {
                    items.extend(new_items);
                }
            }
            // FROZENSET
            0x91 => {
                let m = marks.pop()?;
                let items: Vec<NodeId> = stack.drain(m..).collect();
                let id = arena.alloc(PickleNode::Set(items));
                stack.push(id);
            }
            // MEMOIZE
            0x94 => {
                let top = *stack.last()?;
                let idx = memo.len() as u32;
                memo.insert(idx, top);
            }
            // BINPUT 'q'
            0x71 => {
                let idx = read_u8(data, &mut pos)? as u32;
                let top = *stack.last()?;
                memo.insert(idx, top);
            }
            // LONG_BINPUT 'r'
            0x72 => {
                let idx = read_u32_le(data, &mut pos)?;
                let top = *stack.last()?;
                memo.insert(idx, top);
            }
            // BINGET 'h'
            0x68 => {
                let idx = read_u8(data, &mut pos)? as u32;
                let id = *memo.get(&idx)?;
                stack.push(id);
            }
            // LONG_BINGET 'j'
            0x6a => {
                let idx = read_u32_le(data, &mut pos)?;
                let id = *memo.get(&idx)?;
                stack.push(id);
            }
            // STACK_GLOBAL
            0x93 => {
                let _name = stack.pop()?;
                let _module = stack.pop()?;
                let id = arena.alloc(PickleNode::Global);
                stack.push(id);
            }
            // GLOBAL 'c'
            0x63 => {
                let _module = read_line_slice(data, &mut pos)?;
                let _name = read_line_slice(data, &mut pos)?;
                let id = arena.alloc(PickleNode::Global);
                stack.push(id);
            }
            // NEWOBJ
            0x81 => {
                let _args = stack.pop()?;
                let _cls = stack.pop()?;
                let id = arena.alloc(PickleNode::Object {
                    state: HashMap::new(),
                });
                stack.push(id);
            }
            // NEWOBJ_EX
            0x92 => {
                let _kwargs = stack.pop()?;
                let _args = stack.pop()?;
                let _cls = stack.pop()?;
                let id = arena.alloc(PickleNode::Object {
                    state: HashMap::new(),
                });
                stack.push(id);
            }
            // REDUCE 'R'
            0x52 => {
                let _args = stack.pop()?;
                let _callable = stack.pop()?;
                let id = arena.alloc(PickleNode::Object {
                    state: HashMap::new(),
                });
                stack.push(id);
            }
            // BUILD 'b'
            0x62 => {
                let state_id = stack.pop()?;
                let obj_id = *stack.last()?;
                match arena.get(state_id).cloned() {
                    Some(PickleNode::Dict(_)) => {
                        merge_state_dict(&mut arena, obj_id, state_id);
                    }
                    Some(PickleNode::Tuple(parts)) => {
                        for part_id in parts {
                            merge_state_dict(&mut arena, obj_id, part_id);
                        }
                    }
                    _ => {}
                }
            }
            // Unsupported opcode
            _ => return None,
        }
    }

    None
}

// ---------------------------------------------------------------------------
// Legacy job progress extraction & partial-download reconciliation
// ---------------------------------------------------------------------------

