use std::collections::BTreeSet;
use ziskos::zisklib::{be_bytes_to_u64_4, ecdsa_recover_secp256k1, keccak256, u64_4_to_be_bytes};

pub struct Reader<'a>(pub &'a [u8]);
type Error = &'static str;

impl<'a> Reader<'a> {
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let (head, rest) = self.0.split_at_checked(n).ok_or("truncated evidence")?;
        self.0 = rest;
        Ok(head)
    }
    fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    pub fn field(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u32()?;
        self.take(n as usize)
    }
    fn id(&mut self) -> Result<&'a [u8], Error> {
        let n = self.u16()?;
        self.take(n as usize)
    }
}

fn hex(input: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(2 * input.len());
    for &b in input {
        result.push(DIGITS[(b >> 4) as usize] as char);
        result.push(DIGITS[(b & 15) as usize] as char);
    }
    result
}

pub struct Exchange<'a> {
    pub request: &'a [u8],
    pub response: &'a [u8],
}

fn http_body<'a>(reader: &mut Reader<'a>) -> Result<&'a [u8], Error> {
    let headers = reader.u16()?;
    if headers > 256 { return Err("too many headers"); }
    for _ in 0..headers {
        reader.id()?;
        reader.id()?;
    }
    let result = reader.field()?;
    if !reader.0.is_empty() { return Err("trailing HTTP bytes"); }
    Ok(result)
}

pub fn verify<'a>(metadata: &[u8], envelope: &'a [u8]) -> Result<Vec<Exchange<'a>>, Error> {
    if metadata.len() != 196 { return Err("invalid metadata"); }
    if envelope.len() > 2_000_000 { return Err("auth envelope too large"); }
    let mut input = Reader(envelope);
    if input.take(8)? != b"ASAUTH01" { return Err("auth domain mismatch"); }
    let service = input.field()?;
    if keccak256(service) != metadata[68..100] { return Err("service mismatch"); }
    let expected = hex(&metadata[48..68]);
    let count = input.u16()?;
    if !(1..=100).contains(&count) { return Err("invalid auth count"); }
    let mut unique = BTreeSet::new();
    let mut exchanges = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let request = input.field()?;
        let response = input.field()?;
        let signing = input.field()?;
        let sig = input.take(65)?;
        let mut fields = Reader(signing);
        let domain = fields.field()?;
        let version = fields.field()?;
        let id = fields.field()?;
        let _channel = fields.field()?;
        let _buyer = fields.field()?;
        let seller = fields.field()?;
        let advertised_service = fields.field()?;
        let _provider = fields.field()?;
        let status = fields.field()?;
        let request_hash = fields.field()?;
        let response_hash = fields.field()?;
        let _start = fields.field()?;
        let _end = fields.field()?;
        if !fields.0.is_empty() || domain != b"antseed-response-auth-v1" || version != b"1"
            || seller != expected.as_bytes() || advertised_service != service
            || id.is_empty() || !unique.insert(id)
            || Reader(request).id()? != id
            || request_hash != format!("0x{}", hex(&keccak256(request))).as_bytes()
            || response_hash != format!("0x{}", hex(&keccak256(response))).as_bytes()
        { return Err("signed request/response mismatch"); }
        let mut response_wire = Reader(response);
        if response_wire.id()? != id || status != b"200" || response_wire.u16()? != 200 {
            return Err("response wire header mismatch");
        }
        let recid = match sig[64] { 27 | 28 => sig[64] - 27, _ => return Err("invalid signature recovery id") };
        let tag = b"antseed-data-v1:";
        let prefix = format!("\x19Ethereum Signed Message:\n{}", tag.len() + signing.len());
        let mut msg = prefix.into_bytes();
        msg.extend_from_slice(tag);
        msg.extend_from_slice(signing);
        let z = be_bytes_to_u64_4(&keccak256(&msg));
        let r = be_bytes_to_u64_4(sig[..32].try_into().unwrap());
        let s = be_bytes_to_u64_4(sig[32..64].try_into().unwrap());
        let public = ecdsa_recover_secp256k1(&r, &s, &z, recid).map_err(|_| "recover failed")?;
        let x = u64_4_to_be_bytes(public[..4].try_into().unwrap());
        let y = u64_4_to_be_bytes(public[4..].try_into().unwrap());
        let mut raw = [0u8; 64];
        raw[..32].copy_from_slice(&x);
        raw[32..].copy_from_slice(&y);
        if keccak256(&raw)[12..] != metadata[48..68] { return Err("wrong signer"); }
        let mut request_wire = Reader(request);
        request_wire.id()?;
        let method_len = request_wire.take(1)?[0] as usize;
        if request_wire.take(method_len)? != b"POST" { return Err("unexpected request method"); }
        let path = request_wire.id()?;
        if path != b"/v1/chat/completions" {
            return Err("unexpected signed request path");
        }
        exchanges.push(Exchange {
            request: http_body(&mut request_wire)?,
            response: http_body(&mut response_wire)?,
        });
    }
    if !input.0.is_empty() { return Err("trailing auth evidence"); }
    Ok(exchanges)
}
