/**
 * Copyright (c) 2020, Timothy Stack
 *
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions are met:
 *
 * * Redistributions of source code must retain the above copyright notice, this
 * list of conditions and the following disclaimer.
 * * Redistributions in binary form must reproduce the above copyright notice,
 * this list of conditions and the following disclaimer in the documentation
 * and/or other materials provided with the distribution.
 * * Neither the name of Timothy Stack nor the names of its contributors
 * may be used to endorse or promote products derived from this software
 * without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ''AS IS'' AND ANY
 * EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE FOR ANY
 * DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND
 * ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include "log_data_table.hh"

#include "column_namer.hh"
#include "config.h"
#include "scn/scan.h"

log_data_table::log_data_table(logfile_sub_source& lss,
                               log_vtab_manager& lvm,
                               content_line_t template_line,
                               intern_string_t table_name)
    : log_vtab_impl(table_name), ldt_log_source(lss),
      ldt_template_line(template_line)
{
    auto lf = lss.find(template_line);
    auto format = lf->get_format();

    this->vi_supports_indexes = false;
    this->ldt_format_impl = lvm.lookup_impl(format->get_name());
    this->get_columns_int();
}

void
log_data_table::get_columns_int()
{
    auto& cols = this->ldt_cols;
    auto& metas = this->ldt_value_metas;
    content_line_t cl_copy = this->ldt_template_line;
    auto lf = this->ldt_log_source.find(cl_copy);
    auto format = lf->get_format();
    auto format_name = format->get_name();

    if (this->ldt_format_impl != nullptr) {
        this->ldt_format_impl->get_columns(cols);
    }

    // Pre-mark all column names already provided by the format impl so that
    // body-pair scanning below won't add duplicate columns.
    for (const auto& col : cols) {
        this->ldt_raw_key_to_colname[col.vc_name] = col.vc_name;
    }

    // Scan ALL visible log lines for this format to build the union of all body
    // key names. This lets every key[value] pair from every line appear as a
    // SQL column, with NULL for rows that don't carry that key.
    column_namer cn{column_namer::language::SQL};
    size_t total = this->ldt_log_source.text_line_count();
    for (size_t vi = 0; vi < total; vi++) {
        auto cl = this->ldt_log_source.at(vis_line_t(vi));
        auto* scan_lf = this->ldt_log_source.find_file_ptr(cl);
        if (!scan_lf
            || scan_lf->get_format()->get_name() != format_name)
        {
            continue;
        }
        auto scan_iter = scan_lf->begin() + cl;
        if (!scan_iter->is_message()) {
            continue;
        }

        string_attrs_t sa;
        logline_value_vector line_values;
        scan_lf->read_full_message(scan_iter, line_values.lvv_sbr);
        line_values.lvv_sbr.erase_ansi();
        scan_lf->get_format()->annotate(scan_lf, cl, sa, line_values);
        line_range body = find_string_attr_range(sa, &SA_BODY);
        if (body.lr_end == -1) {
            continue;
        }

        data_scanner ds(line_values.lvv_sbr, body.lr_start, body.lr_end);
        data_parser dp(&ds);
        dp.parse();

        for (auto& pair : dp.dp_pairs) {
            std::string raw_key
                = dp.get_element_string(pair.e_sub_elements->front());
            if (raw_key.empty() || this->ldt_raw_key_to_colname.count(raw_key)) {
                continue;
            }
            auto colname
                = cn.add_column(string_fragment::from_str(raw_key)).to_string();
            this->ldt_raw_key_to_colname[raw_key] = colname;

            int sql_type = SQLITE3_TEXT;
            value_kind_t kind = value_kind_t::VALUE_TEXT;
            std::string collator;
            switch (pair.e_sub_elements->back().value_token()) {
                case DT_IPV4_ADDRESS:
                case DT_IPV6_ADDRESS:
                    collator = "ipaddress";
                    break;
                case DT_NUMBER:
                    sql_type = SQLITE_FLOAT;
                    kind = value_kind_t::VALUE_FLOAT;
                    break;
                default:
                    collator = "naturalnocase";
                    break;
            }
            metas.emplace_back(intern_string::lookup(colname),
                               kind,
                               logline_value_meta::table_column{cols.size()},
                               format.get());
            cols.emplace_back(colname, sql_type, collator);
        }
    }
    // bloom_bits = 0 makes match_bloom_bits() always return true, so next()
    // visits every line of the format (no schema-based early-out).
    this->ldt_bloom_bits = 0;
}

bool
log_data_table::next(log_cursor& lc, logfile_sub_source& lss)
{
    if (lc.is_eof()) {
        return true;
    }

    content_line_t cl = lss.at(lc.lc_curr_line);
    auto* lf = lss.find_file_ptr(cl);
    if (lf->get_format()->get_name() != this->ldt_format_impl->get_name()) {
        return false;
    }
    auto lf_iter = lf->begin() + cl;
    if (!lf_iter->is_message()) {
        return false;
    }

    string_attrs_t sa;
    line_range body;
    logline_value_vector line_values;

    lf->read_full_message(lf_iter, line_values.lvv_sbr);
    line_values.lvv_sbr.erase_ansi();
    lf->get_format()->annotate(lf, cl, sa, line_values);
    body = find_string_attr_range(sa, &SA_BODY);
    if (body.lr_end == -1) {
        return false;
    }

    data_scanner ds(line_values.lvv_sbr, body.lr_start, body.lr_end);
    data_parser dp(&ds);
    dp.parse();

    uint64_t bloom_bits = 1UL << (dp.dp_schema_id.in()[0] % 56);
    bloom_bits |= 1UL << (dp.dp_schema_id.in()[1] % 56);
    lf_iter->merge_bloom_bits(bloom_bits);
    lf_iter->set_schema_computed(true);

    if (dp.dp_pairs.empty()) {
        return false;
    }

    // Build col_name → pair_index map so extract() can find values by column
    // name and emit NULL for columns absent from this particular line.
    this->ldt_col_to_pair_idx.clear();
    size_t pair_idx = 0;
    for (const auto& pair : dp.dp_pairs) {
        std::string raw_key
            = dp.get_element_string(pair.e_sub_elements->front());
        auto it = this->ldt_raw_key_to_colname.find(raw_key);
        if (it != this->ldt_raw_key_to_colname.end()) {
            this->ldt_col_to_pair_idx[it->second] = pair_idx;
        }
        pair_idx++;
    }

    this->ldt_pairs.clear();
    this->ldt_pairs.swap(dp.dp_pairs, __FILE__, __LINE__);

    return true;
}

void
log_data_table::extract(logfile* lf,
                        uint64_t line_number,
                        string_attrs_t& sa,
                        logline_value_vector& values)
{
    auto& line = values.lvv_sbr;

    this->ldt_format_impl->extract(lf, line_number, sa, values);

    // Iterate the union schema. For each column, emit the value if this row
    // has it, or NULL if it does not.
    for (const auto& meta : this->ldt_value_metas) {
        const std::string colname = meta.lvm_name.get();
        auto idx_it = this->ldt_col_to_pair_idx.find(colname);
        if (idx_it == this->ldt_col_to_pair_idx.end()) {
            values.lvv_values.emplace_back(meta);  // NULL
            continue;
        }

        auto pair_iter = this->ldt_pairs.begin();
        std::advance(pair_iter, idx_it->second);
        const auto& pvalue = pair_iter->get_pair_value();
        auto lr = line_range{pvalue.e_capture.c_begin, pvalue.e_capture.c_end};

        switch (pvalue.value_token()) {
            case DT_NUMBER: {
                auto num_view = line.to_string_view(lr);
                auto num_scan_res = scn::scan_value<double>(num_view);
                auto num = num_scan_res ? num_scan_res->value() : 0.0;
                values.lvv_values.emplace_back(meta, num);
                break;
            }
            default:
                values.lvv_values.emplace_back(meta, line, lr);
                break;
        }
    }
}
