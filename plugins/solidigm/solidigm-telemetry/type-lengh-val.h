/* SPDX-License-Identifier: MIT */
/*
 * Copyright (c) 2022 Solidigm.
 *
 * Author: leonardo.da.cunha@solidigm.com
 */
#pragma once

#include "data-area.h"

void sldm_tlv_parse(const struct telemetry_log *tl,
		    enum nvme_telemetry_da da,
		    uint32_t da_offset, uint32_t da_size,
		    struct json_object *tele_obj_array);
