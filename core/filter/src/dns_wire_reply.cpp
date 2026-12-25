#include "filter/filter.hpp"
#include <cctype>
#include <cstdlib>
#include <memory>
#include <ldns/ldns.h>

namespace awgcore::filter {
namespace {
struct PktDeleter {
    void operator()(ldns_pkt* p) const noexcept {
        if (p) ldns_pkt_free(p);
    }
};
using PktPtr = std::unique_ptr<ldns_pkt, PktDeleter>;

PktPtr parse_pkt(std::span<const std::uint8_t> wire) noexcept {
    if (wire.size() < LDNS_HEADER_SIZE) return nullptr;
    ldns_pkt* raw = nullptr;
    if (ldns_wire2pkt(&raw, wire.data(), wire.size()) != LDNS_STATUS_OK || !raw) {
        if (raw) ldns_pkt_free(raw);
        return nullptr;
    }
    return PktPtr(raw);
}

PktPtr build_base_reply(const ldns_pkt* req, ldns_pkt_rcode rcode) noexcept {
    PktPtr resp(ldns_pkt_new());
    if (!resp) return nullptr;
    ldns_pkt_set_id(resp.get(), ldns_pkt_id(req));
    ldns_pkt_set_qr(resp.get(), true);
    ldns_pkt_set_opcode(resp.get(), ldns_pkt_get_opcode(req));
    ldns_pkt_set_rd(resp.get(), ldns_pkt_rd(req));
    ldns_pkt_set_ra(resp.get(), true);
    ldns_pkt_set_rcode(resp.get(), static_cast<std::uint8_t>(rcode));
    ldns_rr* q_rr = ldns_rr_list_rr(ldns_pkt_question(req), 0);
    if (q_rr) {
        ldns_rr* q_clone = ldns_rr_clone(q_rr);
        if (!q_clone || !ldns_pkt_push_rr(resp.get(), LDNS_SECTION_QUESTION, q_clone)) {
            if (q_clone) ldns_rr_free(q_clone);
            return nullptr;
        }
    }
    return resp;
}

bool add_answer_rr(ldns_pkt* resp, const ldns_rdf* owner, std::uint16_t rrtype,
                   std::uint32_t ttl, const std::string& value) noexcept {
    if (!resp || !owner || value.empty()) return false;
    ldns_rdf* rdata = nullptr;
    switch (rrtype) {
        case LDNS_RR_TYPE_A:
            rdata = ldns_rdf_new_frm_str(LDNS_RDF_TYPE_A, value.c_str());
            break;
        case LDNS_RR_TYPE_AAAA:
            rdata = ldns_rdf_new_frm_str(LDNS_RDF_TYPE_AAAA, value.c_str());
            break;
        case LDNS_RR_TYPE_CNAME:
        case LDNS_RR_TYPE_PTR:
            rdata = ldns_dname_new_frm_str(value.c_str());
            break;
        case LDNS_RR_TYPE_TXT:
            rdata = ldns_rdf_new_frm_str(LDNS_RDF_TYPE_STR, value.c_str());
            break;
        default:
            return false;
    }
    if (!rdata) return false;
    ldns_rr* rr = ldns_rr_new();
    ldns_rdf* owner_clone = ldns_rdf_clone(owner);
    if (!rr || !owner_clone) {
        if (rr) ldns_rr_free(rr);
        if (owner_clone) ldns_rdf_deep_free(owner_clone);
        ldns_rdf_deep_free(rdata);
        return false;
    }
    ldns_rr_set_owner(rr, owner_clone);
    ldns_rr_set_ttl(rr, ttl);
    ldns_rr_set_class(rr, LDNS_RR_CLASS_IN);
    ldns_rr_set_type(rr, static_cast<ldns_rr_type>(rrtype));
    if (!ldns_rr_push_rdf(rr, rdata)) {
        ldns_rdf_deep_free(rdata);
        ldns_rr_free(rr);
        return false;
    }
    if (!ldns_pkt_push_rr(resp, LDNS_SECTION_ANSWER, rr)) {
        ldns_rr_free(rr);
        return false;
    }
    return true;
}

std::vector<std::uint8_t> serialize_pkt(const ldns_pkt* resp) noexcept {
    if (!resp) return {};
    std::uint8_t* wire = nullptr;
    std::size_t wire_len = 0;
    if (ldns_pkt2wire(&wire, resp, &wire_len) != LDNS_STATUS_OK || !wire) {
        if (wire) std::free(wire);
        return {};
    }
    std::vector<std::uint8_t> out(wire, wire + wire_len);
    std::free(wire);
    return out;
}
}  // namespace

std::vector<std::uint8_t> DnsFilterEngine::build_block_reply(
    std::span<const std::uint8_t> query_wire, std::uint32_t ttl) noexcept {
    PktPtr req = parse_pkt(query_wire);
    if (!req || ldns_pkt_qdcount(req.get()) < 1) return {};
    ldns_rr* q_rr = ldns_rr_list_rr(ldns_pkt_question(req.get()), 0);
    if (!q_rr) return {};
    PktPtr resp = build_base_reply(req.get(), LDNS_RCODE_NOERROR);
    if (!resp) return {};
    const auto qtype = ldns_rr_get_type(q_rr);
    if (qtype == LDNS_RR_TYPE_A) {
        if (!add_answer_rr(resp.get(), ldns_rr_owner(q_rr), LDNS_RR_TYPE_A, ttl, "0.0.0.0")) return {};
    } else if (qtype == LDNS_RR_TYPE_AAAA) {
        if (!add_answer_rr(resp.get(), ldns_rr_owner(q_rr), LDNS_RR_TYPE_AAAA, ttl, "::")) return {};
    }
    return serialize_pkt(resp.get());
}

std::vector<std::uint8_t> DnsFilterEngine::build_rewrite_reply(
    std::span<const std::uint8_t> query_wire, const FilterDecision& decision) noexcept {
    PktPtr req = parse_pkt(query_wire);
    if (!req || ldns_pkt_qdcount(req.get()) < 1) return {};
    ldns_rr* q_rr = ldns_rr_list_rr(ldns_pkt_question(req.get()), 0);
    if (!q_rr) return {};
    PktPtr resp = build_base_reply(req.get(), static_cast<ldns_pkt_rcode>(decision.rcode));
    if (!resp) return {};
    const ldns_rdf* owner = ldns_rr_owner(q_rr);
    for (const auto& rr : decision.rewrite_rrs) {
        add_answer_rr(resp.get(), owner, rr.rrtype, rr.ttl, rr.value);
    }
    return serialize_pkt(resp.get());
}

std::vector<std::uint8_t> DnsFilterEngine::build_cname_target_query(
    std::span<const std::uint8_t> query_wire, std::string_view target_cname) noexcept {
    if (target_cname.empty()) return {};
    PktPtr req = parse_pkt(query_wire);
    if (!req || ldns_pkt_qdcount(req.get()) < 1) return {};
    const ldns_rr* q_rr = ldns_rr_list_rr(ldns_pkt_question(req.get()), 0);
    if (!q_rr) return {};
    std::string cname(target_cname);
    ldns_pkt* raw_q = nullptr;
    if (ldns_pkt_query_new_frm_str(&raw_q, cname.c_str(), ldns_rr_get_type(q_rr), ldns_rr_get_class(q_rr),
                                   ldns_pkt_rd(req.get()) ? LDNS_RD : 0) != LDNS_STATUS_OK || !raw_q) return {};
    PktPtr out(raw_q);
    ldns_pkt_set_id(out.get(), ldns_pkt_id(req.get()));
    return serialize_pkt(out.get());
}

std::vector<std::uint8_t> DnsFilterEngine::merge_cname_rewrite_reply(
    std::span<const std::uint8_t> query_wire, std::string_view target_cname,
    std::span<const std::uint8_t> target_reply_wire, std::uint32_t ttl) noexcept {
    PktPtr req = parse_pkt(query_wire), up = parse_pkt(target_reply_wire);
    if (!req || ldns_pkt_qdcount(req.get()) < 1) return {};
    const ldns_rr* q_rr = ldns_rr_list_rr(ldns_pkt_question(req.get()), 0);
    if (!q_rr) return {};
    PktPtr resp = build_base_reply(req.get(), up ? ldns_pkt_get_rcode(up.get()) : LDNS_RCODE_NOERROR);
    if (!resp || !add_answer_rr(resp.get(), ldns_rr_owner(q_rr), LDNS_RR_TYPE_CNAME, ttl, std::string(target_cname))) return {};
    if (up) {
        const ldns_rr_list* ans = ldns_pkt_answer(up.get());
        const std::size_t n = ans ? ldns_rr_list_rr_count(ans) : 0U;
        for (std::size_t i = 0; i < n; ++i) {
            if (ldns_rr* cloned = ldns_rr_clone(ldns_rr_list_rr(ans, i))) {
                if (!ldns_pkt_push_rr(resp.get(), LDNS_SECTION_ANSWER, cloned)) ldns_rr_free(cloned);
            }
        }
    }
    return serialize_pkt(resp.get());
}

std::vector<std::string> DnsFilterEngine::extract_response_cnames(
    std::span<const std::uint8_t> reply_wire) noexcept {
    std::vector<std::string> out;
    PktPtr pkt = parse_pkt(reply_wire);
    if (!pkt) return out;
    const ldns_rr_list* ans = ldns_pkt_answer(pkt.get());
    if (!ans) return out;
    const std::size_t count = ldns_rr_list_rr_count(ans);
    for (std::size_t i = 0; i < count; ++i) {
        const ldns_rr* rr = ldns_rr_list_rr(ans, i);
        if (!rr || ldns_rr_get_type(rr) != LDNS_RR_TYPE_CNAME || ldns_rr_rd_count(rr) < 1) continue;
        char* raw = ldns_rdf2str(ldns_rr_rdf(rr, 0));
        if (!raw) continue;
        std::string cname(raw);
        std::free(raw);
        while (!cname.empty() && cname.back() == '.') cname.pop_back();
        for (char& c : cname) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        if (!cname.empty()) out.push_back(std::move(cname));
    }
    return out;
}
}  // namespace awgcore::filter
