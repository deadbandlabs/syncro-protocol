//! Shared parameter registry
//!
//! IDs, names, types, units, ranges, lane/detent addressing
//! Simulator config, C ABI, C# plugin, Python tools derive parameter
//! metadata from tables
//! ID builders clamp out-of-range indices to reserved ids
//! C FFI callers get no validation or panic

use crate::Mode;

/// Reserved unmapped id for negative tests
pub const PARAM_TEST_UNKNOWN: u16 = 0xFFFF;

// Kinds / units / flags
/// Storage type for wire value carried as `f32`
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamKind {
    F32 = 0,
    Bool = 1,
    U8 = 2,
    U16 = 3,
    I16 = 4,
    I32 = 5,
    /// Milliseconds on wire, `Duration` internally
    DurationMs = 6,
    Enum = 7,
}

impl ParamKind {
    /// Variants in discriminant order
    pub const ALL: [ParamKind; 8] = [
        ParamKind::F32,
        ParamKind::Bool,
        ParamKind::U8,
        ParamKind::U16,
        ParamKind::I16,
        ParamKind::I32,
        ParamKind::DurationMs,
        ParamKind::Enum,
    ];

    /// Decode wire byte against `#[repr(u8)]` discriminants
    pub fn from_u8(v: u8) -> Option<ParamKind> {
        Self::ALL.into_iter().find(|k| *k as u8 == v)
    }

    /// Canonical short name for display tools, Python CLI kind dict
    pub fn name(self) -> &'static str {
        match self {
            ParamKind::F32 => "f32",
            ParamKind::Bool => "bool",
            ParamKind::U8 => "u8",
            ParamKind::U16 => "u16",
            ParamKind::I16 => "i16",
            ParamKind::I32 => "i32",
            ParamKind::DurationMs => "duration_ms",
            ParamKind::Enum => "enum",
        }
    }
}

/// UI label and scaling hint
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamUnit {
    Norm = 0,
    Ms = 1,
    Hz = 2,
    Count = 4,
    Raw = 5,
}

impl ParamUnit {
    /// Variants in discriminant order
    /// No `ParamUnit` at discriminant 3
    pub const ALL: [ParamUnit; 5] = [
        ParamUnit::Norm,
        ParamUnit::Ms,
        ParamUnit::Hz,
        ParamUnit::Count,
        ParamUnit::Raw,
    ];

    /// Decode wire byte against `#[repr(u8)]` discriminants
    pub fn from_u8(v: u8) -> Option<ParamUnit> {
        Self::ALL.into_iter().find(|u| *u as u8 == v)
    }

    /// Canonical short name for display tools, Python CLI unit dict
    pub fn name(self) -> &'static str {
        match self {
            ParamUnit::Norm => "(norm)",
            ParamUnit::Ms => "ms",
            ParamUnit::Hz => "Hz",
            ParamUnit::Count => "count",
            ParamUnit::Raw => "raw",
        }
    }
}

/// Descriptor flags
pub type ParamFlags = u8;
/// Device-reported, host writes blocked
pub const FLAG_READONLY: ParamFlags = 0x01;
/// Excluded from preset streams and factory-preset completeness checks
pub const FLAG_NO_PRESET: ParamFlags = 0x02;
/// `min` and `max` are UI hints, parameter plane accepts any finite value
pub const FLAG_SOFT_RANGE: ParamFlags = 0x04;
/// Set by lane/detent add, copy, delete. Valid to transmit, hidden from editors
pub const FLAG_STRUCTURAL: ParamFlags = 0x08;

/// [`Mode`] bitmask for UI registry filtering
pub type ModeMask = u8;
/// Bit for one mode
pub const fn mode_bit(m: Mode) -> ModeMask {
    1 << (m as u8)
}
/// All modes
pub const MODE_ALL: ModeMask = 0xFF;

/// Masks for gated modes
pub const MODE_HPATTERN: ModeMask = mode_bit(Mode::HPattern);
pub const MODE_TRUCK: ModeMask = mode_bit(Mode::Truck);
pub const MODE_PRNDL: ModeMask = mode_bit(Mode::PRNDL);
pub const MODE_HANDBRAKE: ModeMask = mode_bit(Mode::Handbrake);

// `modes` controls UI visibility, not parameter validation. Save and recall
// include every channel parameter in every mode. Runtime gates live in
// `cogbox-sim/src/shifter/channel.rs`; only `absolute_gears` consumers use
// `MODE_HPATTERN | MODE_TRUCK`
// Gear-reporting rows use `MODE_TRUCK`, all other rows use `MODE_ALL`
// Selector rows use `MODE_PRNDL`, handbrake rows `MODE_HANDBRAKE`

/// Globally addressed parameter
#[derive(Clone, Copy, Debug)]
pub struct ParamDesc {
    pub id: u16,
    pub name: &'static str,
    pub kind: ParamKind,
    pub unit: ParamUnit,
    pub min: f32,
    pub max: f32,
    pub flags: ParamFlags,
    pub modes: ModeMask,
}

impl ParamDesc {
    /// Override [`MODE_ALL`] UI mask
    const fn modes(mut self, modes: ModeMask) -> Self {
        self.modes = modes;
        self
    }

    /// Sets [`FLAG_STRUCTURAL`]
    const fn structural(mut self) -> Self {
        self.flags |= FLAG_STRUCTURAL;
        self
    }
}

/// Field in a per-lane/detent/role/slot table
#[derive(Clone, Copy, Debug)]
pub struct FieldDesc {
    pub field: u8,
    pub name: &'static str,
    pub kind: ParamKind,
    pub unit: ParamUnit,
    pub min: f32,
    pub max: f32,
    pub flags: ParamFlags,
}

impl FieldDesc {
    /// Mark slider-only bounds with [`FLAG_SOFT_RANGE`]
    const fn soft(mut self) -> Self {
        self.flags |= FLAG_SOFT_RANGE;
        self
    }

    /// Sets [`FLAG_STRUCTURAL`]
    const fn structural(mut self) -> Self {
        self.flags |= FLAG_STRUCTURAL;
        self
    }

    /// Excludes the field from preset streams and factory-preset checks
    const fn no_preset(mut self) -> Self {
        self.flags |= FLAG_NO_PRESET;
        self
    }

    /// Marks the field device-reported and host-readonly
    const fn readonly(mut self) -> Self {
        self.flags |= FLAG_READONLY;
        self
    }
}

const fn p(
    id: u16,
    name: &'static str,
    kind: ParamKind,
    unit: ParamUnit,
    min: f32,
    max: f32,
) -> ParamDesc {
    ParamDesc {
        id,
        name,
        kind,
        unit,
        min,
        max,
        flags: 0,
        modes: MODE_ALL,
    }
}
const fn f(
    field: u8,
    name: &'static str,
    kind: ParamKind,
    unit: ParamUnit,
    min: f32,
    max: f32,
) -> FieldDesc {
    FieldDesc {
        field,
        name,
        kind,
        unit,
        min,
        max,
        flags: 0,
    }
}

// Structured addressing
//
// group = (id >> 8):
//   0x00        global, all modes
//   0x02        channel-mode globals
//   0x03        OscGuard fields (ID low byte = field), all modes
//   0x04        region globals
//   0x05        reserved, unallocated
//   0x06        binding params for device scan/select,
//               role = (id >> 4) & 0xF (0 = main FFB stick, 1..3 = accessories),
//               field = id & 0xF
//   0x07        function-input map for accessory roles,
//               role = (id >> 4) & 0xF, slot = id & 0xF (value = evdev key code)
//   0x08        gear-map input cells; pocket = (id >> 4) & 0xF, combo = id & 0xF
//               (value = expected telemetry gear, or GEAR_BLOCKED)
//   0x09        gear-map output cells; same encoding as 0x08
//               (value = reported HID button-gear, or GEAR_BLOCKED)
//   0x0A..=0x0F tierod params, reserved
//   0x10..=0x17 lane N (N = group - 0x10), field = id & 0xFF
//   0x20..=0x27 lane N detents (N = group - 0x20),
//               detent = (id >> 4) & 0xF, field = id & 0xF
//
// Wire capacity 8 lanes, 16 detents per lane
pub const LANE_GROUP_BASE: u8 = 0x10;
pub const DETENT_GROUP_BASE: u8 = 0x20;
/// Wire lanes in groups 0x10..=0x17, lane groups 8..=15 reserved
pub const WIRE_MAX_LANES: u8 = 8;
/// Detents per lane addressable by one nibble
pub const WIRE_MAX_DETENTS: u8 = 16;
/// Binding parameter group for device scan/select (role 0 = main FFB stick,
/// roles 1..3 = accessories)
pub const BINDING_GROUP: u8 = 0x06;
/// Roles addressable by the role nibble of a binding id
pub const WIRE_MAX_ROLES: u8 = 4;
/// Function-input map group
pub const FUNCTION_INPUT_GROUP: u8 = 0x07;
/// Input slots addressable by the slot nibble of a function-input id
pub const WIRE_MAX_FUNCTION_INPUTS: u8 = 16;
/// Unmapped-button sentinel for function-input slots
pub const FUNCTION_INPUT_UNMAPPED: u16 = 0xFFFF;
/// Gear-map input group (pocket, combo) -> expected telemetry gear
pub const GEAR_MAP_INPUT_GROUP: u8 = 0x08;
/// Gear-map output group (pocket, combo) -> reported HID button-gear
pub const GEAR_MAP_OUTPUT_GROUP: u8 = 0x09;
/// Max forward pockets addressable by pocket nibble (0x1..0x8)
pub const WIRE_MAX_POCKETS: u8 = 8;
/// Max reverse pockets addressable by pocket nibble (0xF..0xC)
pub const WIRE_MAX_REVERSE: u8 = 4;
/// Max combos per pocket (bit0=split, bit1=range -> 0..3)
pub const WIRE_MAX_COMBOS: u8 = 4;
/// Cell value for combinations absent on a gearbox
pub const GEAR_BLOCKED: i8 = -128;

/// First tierod param group
pub const TIEROD_GROUP_BASE: u8 = 0x0A;
/// Last tierod param group
pub const TIEROD_GROUP_LAST: u8 = 0x0F;
/// First tierod param id
pub const TIEROD_ID_MIN: u16 = (TIEROD_GROUP_BASE as u16) << 8;
/// Last tierod param id
pub const TIEROD_ID_MAX: u16 = ((TIEROD_GROUP_LAST as u16) << 8) | 0xFF;

/// True for tierod-reserved ids
///
/// [`decode`] maps these to [`ParamAddr::Global`]
pub const fn is_tierod_param(id: u16) -> bool {
    id >= TIEROD_ID_MIN && id <= TIEROD_ID_MAX
}

/// Nibble index at or above `max` clamps to reserved `0x0F`,
/// shared by all out-of-range indices
const fn reserved_if_over(x: u8, max: u8) -> u8 {
    if x >= max { 0x0F } else { x }
}

/// Absolute ID for a lane field
///
/// Lanes at or above `WIRE_MAX_LANES` use reserved lane 15
pub const fn lane_param(lane: u8, field: u8) -> u16 {
    let lane = reserved_if_over(lane, WIRE_MAX_LANES);
    (((LANE_GROUP_BASE + lane) as u16) << 8) | field as u16
}

/// Absolute ID for a lane detent field
///
/// Lane handling matches [`lane_param`]. Low-nibble detent and field values
/// are wire-valid. Host tools validate configured counts
pub const fn detent_param(lane: u8, detent: u8, field: u8) -> u16 {
    let lane = reserved_if_over(lane, WIRE_MAX_LANES);
    (((DETENT_GROUP_BASE + lane) as u16) << 8)
        | (((detent & 0x0F) as u16) << 4)
        | (field as u16 & 0x0F)
}

/// Absolute ID for a binding field in group 0x06
///
/// Roles at or above `WIRE_MAX_ROLES` use reserved role 0x0F
/// Low-nibble field values are wire-valid
pub const fn binding_param(role: u8, field: u8) -> u16 {
    let role = reserved_if_over(role, WIRE_MAX_ROLES);
    ((BINDING_GROUP as u16) << 8) | ((role as u16) << 4) | (field as u16 & 0x0F)
}

/// Absolute ID for a function-input slot in group 0x07
///
/// Roles at or above `WIRE_MAX_ROLES` use reserved role 0x0F
/// Low-nibble slot values are wire-valid
/// Host tools validate slot against assigned function's input count
pub const fn function_input_param(role: u8, slot: u8) -> u16 {
    let role = reserved_if_over(role, WIRE_MAX_ROLES);
    ((FUNCTION_INPUT_GROUP as u16) << 8) | ((role as u16) << 4) | (slot as u16 & 0x0F)
}

/// Wire id for gear-map input cell
/// `pocket`: 1..=8 forward or 0xF..0xC reverse -1..-4
/// `combo`: bit0=split (0=direct,1=overdrive), bit1=range (0=low,1=high), 0..=3
pub const fn gear_map_input_param(pocket: u8, combo: u8) -> u16 {
    (GEAR_MAP_INPUT_GROUP as u16) << 8 | (pocket as u16 & 0x0F) << 4 | (combo as u16 & 0x0F)
}

/// Wire id for gear-map output cell, same encoding as input
pub const fn gear_map_output_param(pocket: u8, combo: u8) -> u16 {
    (GEAR_MAP_OUTPUT_GROUP as u16) << 8 | (pocket as u16 & 0x0F) << 4 | (combo as u16 & 0x0F)
}

/// Decoded parameter address
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamAddr {
    /// Exact ID in group 0x00, 0x02, or 0x04
    Global(u16),
    /// OscGuard field in group 0x03
    Osc(u8),
    /// Binding param in group 0x06, one device role
    /// (0 = main FFB stick, 1..3 = accessories) and binding field
    Binding {
        role: u8,
        field: u8,
    },
    /// Function-input slot in group 0x07, one accessory role and
    /// one named input of its assigned function
    FunctionInput {
        role: u8,
        slot: u8,
    },
    /// Gear-map input cell in group 0x08, pocket+combo -> expected telemetry gear
    GearMapInput {
        pocket: u8,
        combo: u8,
    },
    /// Gear-map output cell in group 0x09, pocket+combo -> reported HID button-gear
    GearMapOutput {
        pocket: u8,
        combo: u8,
    },
    Lane {
        lane: u8,
        field: u8,
    },
    Detent {
        lane: u8,
        detent: u8,
        field: u8,
    },
}

/// Decode ID from bits, registry-independent
pub const fn decode(id: u16) -> ParamAddr {
    let group = (id >> 8) as u8;
    match group {
        0x03 => ParamAddr::Osc(id as u8),
        BINDING_GROUP => ParamAddr::Binding {
            role: ((id >> 4) & 0x0F) as u8,
            field: (id & 0x0F) as u8,
        },
        FUNCTION_INPUT_GROUP => ParamAddr::FunctionInput {
            role: ((id >> 4) & 0x0F) as u8,
            slot: (id & 0x0F) as u8,
        },
        GEAR_MAP_INPUT_GROUP => ParamAddr::GearMapInput {
            pocket: ((id >> 4) & 0x0F) as u8,
            combo: (id & 0x0F) as u8,
        },
        GEAR_MAP_OUTPUT_GROUP => ParamAddr::GearMapOutput {
            pocket: ((id >> 4) & 0x0F) as u8,
            combo: (id & 0x0F) as u8,
        },
        0x10..=0x17 => ParamAddr::Lane {
            lane: group - LANE_GROUP_BASE,
            field: (id & 0xFF) as u8,
        },
        0x20..=0x27 => ParamAddr::Detent {
            lane: group - DETENT_GROUP_BASE,
            detent: ((id >> 4) & 0x0F) as u8,
            field: (id & 0x0F) as u8,
        },
        _ => ParamAddr::Global(id),
    }
}

// Named IDs mirroring cogbox-sim/config.rs param_set/param_get arms
//
// group 0x00, all modes
pub const FF_LEVEL: u16 = 0x0001;
pub const CENTER_DEADZONE: u16 = 0x0002;
// 0x0003 available

// group 0x02, Channel mode
pub const THROW_DAMP: u16 = 0x0200;
pub const THROW_DAMP_TAU: u16 = 0x0201;
pub const PERP_DAMP_TAU: u16 = 0x0202;
pub const TORQUE_LEAD: u16 = 0x0203;
pub const ASSIST_ENABLED: u16 = 0x0204;
pub const ASSIST_FROM: u16 = 0x0205;
pub const ASSIST_TO: u16 = 0x0206;
pub const ASSIST_TIMEOUT: u16 = 0x0207;
pub const GRIND_FRAC: u16 = 0x0208;
pub const GRIND_HZ: u16 = 0x0209;
pub const GRIND_PRESS: u16 = 0x020A;
pub const ENGINE_VIB_MAGNITUDE: u16 = 0x020B;
pub const TORQUE_LOCK_GAIN: u16 = 0x020C;
pub const TORQUE_LOCK_CAP: u16 = 0x020D;
pub const GRIND_PREEMPT: u16 = 0x020E;
pub const ENTRY_RESIST_GAIN: u16 = 0x020F;
pub const ENTRY_CHATTER: u16 = 0x0210;
pub const MOUNT_SHIFT: u16 = 0x0211;
pub const RECENTER_K: u16 = 0x0212;
pub const RECENTER_TIMEOUT: u16 = 0x0213;
pub const DIRECT_GEAR_REPORT: u16 = 0x0214;
pub const EXTENDED_GEAR_REPORT: u16 = 0x0215;
pub const RANGE_SPLIT_REPORT_MODE: u16 = 0x0216;
pub const GEAR_MAP_MODE: u16 = 0x0217;
/// Minimum road speed (km/h) for float-shift entry deny
pub const PREEMPT_SPEED_MIN: u16 = 0x0218;
/// PRNDL gear selector report, 0 = Drive + seq pulses, 1 = seq pulses only,
/// 2 = absolute gear (tracked, resynced from telemetry),
/// 3 = GEAR_SELECT_BUTTON held instead of Drive + seq,
/// 4 = Drive + seq, GEAR_SELECT_BUTTON pulsed on gate entry and exit
pub const GEAR_SELECT_REPORT: u16 = 0x0219;
/// Highest gear in `GEAR_SELECT_REPORT` = 2, 1..=18
pub const GEAR_SELECT_MAX: u16 = 0x021A;
/// Handbrake axis fraction where BTN_HANDBRAKE sets, 0 = digital bit off
pub const HANDBRAKE_ON: u16 = 0x021B;
/// Handbrake axis fraction below HANDBRAKE_ON where BTN_HANDBRAKE clears
pub const HANDBRAKE_HYST: u16 = 0x021C;
/// Button bit (0..=31, BTN_* numbering) for GEAR_SELECT_REPORT 3 and 4
pub const GEAR_SELECT_BUTTON: u16 = 0x021D;

// group 0x03, OscGuard settings in all modes, low byte is field
pub const OSC_ENABLED: u16 = 0x0300;
pub const OSC_BAND_HI_TAU: u16 = 0x0301;
pub const OSC_BAND_LO_TAU: u16 = 0x0302;
pub const OSC_ENV_TAU: u16 = 0x0303;
pub const OSC_AMP: u16 = 0x0304;
pub const OSC_K_FLOOR: u16 = 0x0305;
pub const OSC_STABLE_LEVEL: u16 = 0x0306;
pub const OSC_ATTACK: u16 = 0x0307;
pub const OSC_FORCE_ATTACK: u16 = 0x0308;
pub const OSC_RELEASE: u16 = 0x0309;
pub const OSC_DITHER_TAU: u16 = 0x030A;
pub const OSC_DITHER_EDGE_FRAC: u16 = 0x030B;

// group 0x04, Region
pub const REGION_CORNER_RADIUS: u16 = 0x0400;
pub const REGION_CENTER_SPRING_K: u16 = 0x0401;
pub const REGION_RELEASE_LEAD: u16 = 0x0402;
pub const REGION_LANE_COUNT: u16 = 0x0403;
pub const REGION_SPRING_MODE: u16 = 0x0404;

// lane field offsets (into groups 0x10..=0x17)
pub const LF_A_X: u8 = 0x00;
pub const LF_A_Y: u8 = 0x01;
pub const LF_B_X: u8 = 0x02;
pub const LF_B_Y: u8 = 0x03;
pub const LF_HALF_WIDTH: u8 = 0x04;
pub const LF_WALL_K: u8 = 0x05;
pub const LF_WALL_K2: u8 = 0x06;
pub const LF_EXP: u8 = 0x07;
// 0x08 and 0x09 reserved
pub const LF_DAMP: u8 = 0x0A;
pub const LF_DAMP2: u8 = 0x0B;
pub const LF_CENTER_K: u8 = 0x0C;
pub const LF_PRIORITY: u8 = 0x0D;
pub const LF_OPEN_ENDS: u8 = 0x0E;
pub const LF_DETENT_COUNT: u8 = 0x0F;
pub const LF_ENDS_WALL_K: u8 = 0x10;
pub const LF_ENDS_WALL_K2: u8 = 0x11;
pub const LF_ENDS_DAMP: u8 = 0x12;
// 0x13 and 0x14 reserved for `k_out_ratio` and `damp_out_ratio`
/// Lane throw (0 at a, 1 at b) on buttons-report slider (`GearState::handbrake_axis`)
pub const LF_AXIS_REPORT: u8 = 0x15;
/// Constant SW force along the throw toward `hw_throw_spring_center`
pub const LF_THROW_PRELOAD: u8 = 0x16;
/// Constant SW force perpendicular to the lane, + = slot_dir.perp() (left of a->b)
pub const LF_PERP_BIAS: u8 = 0x17;
pub const LF_HW_FRICTION: u8 = 0x20;
pub const LF_HW_FRICTION_SAT: u8 = 0x21;
pub const LF_HW_THROW_SPRING_K: u8 = 0x22;
pub const LF_HW_THROW_SPRING_SAT: u8 = 0x23;
pub const LF_HW_DAMPER: u8 = 0x24;
pub const LF_HW_DAMPER_SAT: u8 = 0x25;
pub const LF_HW_PERP_DAMPER: u8 = 0x26;
/// Throw-spring rest point along a->b, 0 = midpoint (today), -1 = a, +1 = b
pub const LF_HW_THROW_SPRING_CENTER: u8 = 0x27;

// detent field nibbles (into groups 0x20..=0x27)
pub const DF_AT_X: u8 = 0x0;
pub const DF_AT_Y: u8 = 0x1;
pub const DF_STRENGTH: u8 = 0x2;
pub const DF_HALF_WIDTH: u8 = 0x3;
pub const DF_KIND: u8 = 0x4;
pub const DF_DAMP: u8 = 0x5;
pub const DF_DAMP2: u8 = 0x6;
pub const DF_HOLD_K: u8 = 0x7;
pub const DF_HOLD_FRICTION: u8 = 0x8;
pub const DF_HOLD_DAMPER: u8 = 0x9;
pub const DF_K_ASYM_RATIO: u8 = 0xA;
pub const DF_HOLD_HALF_WIDTH: u8 = 0xB;
pub const DF_GEAR: u8 = 0xC;
pub const DF_FOR_GEAR: u8 = 0xD;
pub const DF_KEEP_ON_RECENTER: u8 = 0xE;

// binding field nibbles (into group 0x06)
pub const BF_MATCH: u8 = 0x0;
pub const BF_VENDOR: u8 = 0x1;
pub const BF_PRODUCT: u8 = 0x2;
pub const BF_FUNCTION: u8 = 0x3;
pub const BF_STATUS: u8 = 0xF;

// function-input field nibbles (into group 0x07)
pub const FI_CODE: u8 = 0x0;

// Descriptor tables
// Ranges follow config.rs clamps where defined
// Other ranges use natural spans or practical slider bounds

/// Globals in groups 0x00, 0x02, 0x03, and 0x04
#[rustfmt::skip]
pub const GLOBAL_PARAMS: &[ParamDesc] = &[
    // group 0x00
    p(FF_LEVEL, "ff_level", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    p(CENTER_DEADZONE, "center_deadzone", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    // group 0x02
    p(THROW_DAMP, "throw_damp", ParamKind::F32, ParamUnit::Raw, 0.0, 10.0),
    p(THROW_DAMP_TAU, "throw_damp_tau", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(PERP_DAMP_TAU, "perp_damp_tau", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    // `est.state_at(lead)` runs outside `absolute_gears`, including sequential mode
    p(TORQUE_LEAD, "torque_lead", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    // `absolute_gears` gates assist, grind, recenter, torque lock, entry resist,
    // chatter. Entry resist and chatter also depend on `preempt_margin`
    p(ASSIST_ENABLED, "assist_enabled", ParamKind::Bool, ParamUnit::Raw, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(ASSIST_FROM, "assist_from", ParamKind::I16, ParamUnit::Raw, -128.0, 127.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(ASSIST_TO, "assist_to", ParamKind::I16, ParamUnit::Raw, -128.0, 127.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(ASSIST_TIMEOUT, "assist_timeout", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 5000.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(GRIND_FRAC, "grind_frac", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(GRIND_HZ, "grind_hz", ParamKind::F32, ParamUnit::Hz, 0.0, 200.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(GRIND_PRESS, "grind_press", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(ENGINE_VIB_MAGNITUDE, "engine_vib_magnitude", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    p(TORQUE_LOCK_GAIN, "torque_lock_gain", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(TORQUE_LOCK_CAP, "torque_lock_cap", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(GRIND_PREEMPT, "grind_preempt", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(ENTRY_RESIST_GAIN, "entry_resist_gain", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(ENTRY_CHATTER, "entry_chatter", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(MOUNT_SHIFT, "mount_shift", ParamKind::F32, ParamUnit::Norm, 0.0, 0.5),
    p(RECENTER_K, "recenter_k", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(RECENTER_TIMEOUT, "recenter_timeout", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(DIRECT_GEAR_REPORT, "direct_gear_report", ParamKind::Bool, ParamUnit::Raw, 0.0, 1.0).modes(MODE_TRUCK),
    p(EXTENDED_GEAR_REPORT, "extended_gear_report", ParamKind::Bool, ParamUnit::Raw, 0.0, 1.0).modes(MODE_TRUCK),
    p(RANGE_SPLIT_REPORT_MODE, "range_split_report_mode", ParamKind::Enum, ParamUnit::Raw, 0.0, 2.0).modes(MODE_TRUCK),
    p(GEAR_MAP_MODE, "gear_map_mode", ParamKind::Enum, ParamUnit::Raw, 0.0, 1.0).modes(MODE_TRUCK),
    p(PREEMPT_SPEED_MIN, "preempt_speed_min", ParamKind::F32, ParamUnit::Raw, 0.0, 50.0).modes(MODE_HPATTERN | MODE_TRUCK),
    p(GEAR_SELECT_REPORT, "gear_select_report", ParamKind::Enum, ParamUnit::Raw, 0.0, 4.0).modes(MODE_PRNDL),
    p(GEAR_SELECT_MAX, "gear_select_max", ParamKind::U8, ParamUnit::Count, 1.0, 18.0).modes(MODE_PRNDL),
    p(HANDBRAKE_ON, "handbrake_on", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0).modes(MODE_HANDBRAKE),
    p(HANDBRAKE_HYST, "handbrake_hyst", ParamKind::F32, ParamUnit::Norm, 0.0, 0.5).modes(MODE_HANDBRAKE),
    p(GEAR_SELECT_BUTTON, "gear_select_button", ParamKind::U8, ParamUnit::Raw, 0.0, 31.0).modes(MODE_PRNDL),
    // group 0x03 (OscGuard)
    p(OSC_ENABLED, "osc_enabled", ParamKind::Bool, ParamUnit::Raw, 0.0, 1.0),
    p(OSC_BAND_HI_TAU, "osc_band_hi_tau", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(OSC_BAND_LO_TAU, "osc_band_lo_tau", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(OSC_ENV_TAU, "osc_env_tau", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(OSC_AMP, "osc_amp", ParamKind::F32, ParamUnit::Raw, 0.0, 10.0),
    p(OSC_K_FLOOR, "osc_k_floor", ParamKind::F32, ParamUnit::Raw, 0.0, 10.0),
    p(OSC_STABLE_LEVEL, "osc_stable_level", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    p(OSC_ATTACK, "osc_attack", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(OSC_FORCE_ATTACK, "osc_force_attack", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(OSC_RELEASE, "osc_release", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(OSC_DITHER_TAU, "osc_dither_tau", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(OSC_DITHER_EDGE_FRAC, "osc_dither_edge_frac", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    // group 0x04 (region)
    p(REGION_CORNER_RADIUS, "region_corner_radius", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    p(REGION_CENTER_SPRING_K, "region_center_spring_k", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    p(REGION_RELEASE_LEAD, "region_release_lead", ParamKind::DurationMs, ParamUnit::Ms, 0.0, 1000.0),
    p(REGION_LANE_COUNT, "region_lane_count", ParamKind::U8, ParamUnit::Count, 1.0, 8.0).structural(),
    p(REGION_SPRING_MODE, "region_spring_mode", ParamKind::Enum, ParamUnit::Raw, 0.0, 1.0), // 0=throw, 1=center
];

/// Fields repeated per lane in groups 0x10..=0x17
#[rustfmt::skip]
pub const LANE_FIELDS: &[FieldDesc] = &[
    // Position bounds are slider hints, finite force targets valid
    // Width bounds are enforced geometry limits
    f(LF_A_X, "a_x", ParamKind::F32, ParamUnit::Norm, -2.0, 2.0).soft(),
    f(LF_A_Y, "a_y", ParamKind::F32, ParamUnit::Norm, -2.0, 2.0).soft(),
    f(LF_B_X, "b_x", ParamKind::F32, ParamUnit::Norm, -2.0, 2.0).soft(),
    f(LF_B_Y, "b_y", ParamKind::F32, ParamUnit::Norm, -2.0, 2.0).soft(),
    f(LF_HALF_WIDTH, "half_width", ParamKind::F32, ParamUnit::Norm, 0.0, 2.0),
    f(LF_WALL_K, "wall_k", ParamKind::F32, ParamUnit::Raw, 0.0, 50.0).soft(),
    f(LF_WALL_K2, "wall_k2", ParamKind::F32, ParamUnit::Raw, 0.0, 50.0).soft(),
    f(LF_EXP, "exp", ParamKind::I32, ParamUnit::Raw, 0.0, 16.0),
    // Practical tuning hints, device clamps at own bounds
    f(LF_DAMP, "damp", ParamKind::F32, ParamUnit::Raw, 0.0, 0.5).soft(),
    f(LF_DAMP2, "damp2", ParamKind::F32, ParamUnit::Raw, 0.0, 0.5).soft(),
    f(LF_CENTER_K, "center_k", ParamKind::F32, ParamUnit::Raw, 0.0, 50.0).soft(),
    f(LF_PRIORITY, "priority", ParamKind::U8, ParamUnit::Count, 0.0, 255.0),
    f(LF_OPEN_ENDS, "open_ends", ParamKind::Bool, ParamUnit::Raw, 0.0, 1.0),
    f(LF_DETENT_COUNT, "detent_count", ParamKind::U8, ParamUnit::Count, 0.0, 16.0).structural(),
    f(LF_ENDS_WALL_K, "ends_wall_k", ParamKind::F32, ParamUnit::Raw, 0.0, 50.0).soft(),
    f(LF_ENDS_WALL_K2, "ends_wall_k2", ParamKind::F32, ParamUnit::Raw, 0.0, 50.0).soft(),
    f(LF_ENDS_DAMP, "ends_damp", ParamKind::F32, ParamUnit::Raw, 0.0, 0.5).soft(),
    f(LF_AXIS_REPORT, "axis_report", ParamKind::Bool, ParamUnit::Raw, 0.0, 1.0),
    f(LF_THROW_PRELOAD, "throw_preload", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    f(LF_PERP_BIAS, "perp_bias", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(LF_HW_FRICTION, "hw_friction", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(LF_HW_FRICTION_SAT, "hw_friction_sat", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    f(LF_HW_THROW_SPRING_K, "hw_throw_spring_k", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(LF_HW_THROW_SPRING_SAT, "hw_throw_spring_sat", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    f(LF_HW_DAMPER, "hw_damper", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(LF_HW_DAMPER_SAT, "hw_damper_sat", ParamKind::F32, ParamUnit::Norm, 0.0, 1.0),
    f(LF_HW_PERP_DAMPER, "hw_perp_damper", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(LF_HW_THROW_SPRING_CENTER, "hw_throw_spring_center", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
];

/// Fields repeated per detent in groups 0x20..=0x27, one per nibble
#[rustfmt::skip]
pub const DETENT_FIELDS: &[FieldDesc] = &[
    // Position bounds are soft, maximum width 2.0 enforced
    f(DF_AT_X, "at_x", ParamKind::F32, ParamUnit::Norm, -2.0, 2.0).soft(),
    f(DF_AT_Y, "at_y", ParamKind::F32, ParamUnit::Norm, -2.0, 2.0).soft(),
    f(DF_STRENGTH, "strength", ParamKind::F32, ParamUnit::Raw, 0.0, 2.0).soft(),
    f(DF_HALF_WIDTH, "half_width", ParamKind::F32, ParamUnit::Norm, 0.0, 2.0),
    f(DF_KIND, "kind", ParamKind::Enum, ParamUnit::Raw, 0.0, 2.0),
    f(DF_DAMP, "damp", ParamKind::F32, ParamUnit::Raw, 0.0, 0.5).soft(),
    f(DF_DAMP2, "damp2", ParamKind::F32, ParamUnit::Raw, 0.0, 0.5).soft(),
    f(DF_HOLD_K, "hold_k", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(DF_HOLD_FRICTION, "hold_friction", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(DF_HOLD_DAMPER, "hold_damper", ParamKind::F32, ParamUnit::Norm, -1.0, 1.0),
    f(DF_K_ASYM_RATIO, "k_asym_ratio", ParamKind::F32, ParamUnit::Raw, 0.0, 10.0),
    f(DF_HOLD_HALF_WIDTH, "hold_half_width", ParamKind::F32, ParamUnit::Norm, 0.0, 2.0),
    f(DF_GEAR, "gear", ParamKind::I16, ParamUnit::Count, -128.0, 127.0), // Full i8 covers sequential HID codes and TAG_PARK..=TAG_GEAR_SELECT
    f(DF_FOR_GEAR, "for_gear", ParamKind::I16, ParamUnit::Count, -128.0, 127.0),
    f(DF_KEEP_ON_RECENTER, "keep_on_recenter", ParamKind::Bool, ParamUnit::Raw, 0.0, 1.0),
];

/// Fields repeated per role in group 0x06, one row per binding field
///
/// Hardware binding is runtime scan/select state. Every row carries [`FLAG_NO_PRESET`]
/// [`BF_STATUS`] is device-reported and carries [`FLAG_READONLY`]
#[rustfmt::skip]
pub const BINDING_FIELDS: &[FieldDesc] = &[
    // match: 0=auto, 1=pinned vid/pid, 2=role disabled
    f(BF_MATCH, "match", ParamKind::Enum, ParamUnit::Raw, 0.0, 2.0).no_preset(),
    f(BF_VENDOR, "vendor", ParamKind::U16, ParamUnit::Raw, 0.0, 65535.0).no_preset(),
    f(BF_PRODUCT, "product", ParamKind::U16, ParamUnit::Raw, 0.0, 65535.0).no_preset(),
    // function: 0=ffb-stick, 1=range-split, 2=reverse-lockout, 15=none (unassigned, FN_NONE)
    // max = 15 (full nibble), function_ids_fit_bf_function_range guards overflow
    f(BF_FUNCTION, "function", ParamKind::Enum, ParamUnit::Raw, 0.0, 15.0).no_preset(),
    // status: 0=unbound, 1=bound, 2=waiting-pinned, 3=ambiguous
    f(BF_STATUS, "status", ParamKind::Enum, ParamUnit::Raw, 0.0, 3.0).no_preset().readonly(),
];

// Accessory function descriptors. Role pinned to a device, assigned one
// function whose named inputs map to buttons on the bound accessory
// Input slot index is position in `inputs`
pub const FN_FFB_STICK: u8 = 0;
pub const FN_RANGE_SPLIT: u8 = 1;
pub const FN_REVERSE_LOCKOUT: u8 = 2;
/// Unassigned function sentinel
pub const FN_NONE: u8 = 0xF;

/// Accessory function a role can be assigned
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FunctionDesc {
    pub id: u8,
    pub name: &'static str,
    pub inputs: &'static [&'static str],
}

/// Registered accessory functions addressable by [`BF_FUNCTION`]
#[rustfmt::skip]
pub const FUNCTIONS: &[FunctionDesc] = &[
    FunctionDesc { id: FN_FFB_STICK,       name: "ffb-stick",       inputs: &[] },
    FunctionDesc { id: FN_RANGE_SPLIT,     name: "range-split",     inputs: &["range_hi", "range_lo", "split_up", "split_down"] },
    // reverse-lockout's single input named "unlock"
    // reverse requires unlock pressed
    FunctionDesc { id: FN_REVERSE_LOCKOUT, name: "reverse-lockout", inputs: &["unlock"] },
];

/// Look up a function descriptor by id
fn function_desc(id: u8) -> Option<&'static FunctionDesc> {
    FUNCTIONS.iter().find(|f| f.id == id)
}

/// Short label for a function id, including the `FN_NONE` sentinel
pub fn function_name(id: u8) -> &'static str {
    match function_desc(id) {
        Some(desc) => desc.name,
        None if id == FN_NONE => "none",
        None => "unknown",
    }
}

/// Fields repeated per role in group 0x07, one row per function-input field
///
/// Button maps are runtime scan/select state
/// Every row carries [`FLAG_NO_PRESET`]
#[rustfmt::skip]
pub const FUNCTION_INPUT_FIELDS: &[FieldDesc] = &[
    // value = raw evdev KEY_*/BTN_* code, or FUNCTION_INPUT_UNMAPPED
    f(FI_CODE, "code", ParamKind::U16, ParamUnit::Raw, 0.0, 65535.0).no_preset(),
];

// Gear-map cells addressed directly by (pocket,combo) nibbles

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tierod_bounds_and_decode_routes() {
        assert!(is_tierod_param(TIEROD_ID_MIN));
        assert!(is_tierod_param(TIEROD_ID_MAX));
        assert!(!is_tierod_param(TIEROD_ID_MIN - 1));
        assert!(!is_tierod_param(TIEROD_ID_MAX + 1));
        assert_eq!(decode(0x0304), ParamAddr::Osc(0x04));
        assert_eq!(decode(0x0211), ParamAddr::Global(MOUNT_SHIFT));
    }

    #[test]
    fn mode_tags_are_exact() {
        // Mirror channel.rs `absolute_gears` gates, other rows use `MODE_ALL`
        let expected_gated: &[u16] = &[
            ASSIST_ENABLED,
            ASSIST_FROM,
            ASSIST_TO,
            ASSIST_TIMEOUT,
            GRIND_FRAC,
            GRIND_HZ,
            GRIND_PRESS,
            GRIND_PREEMPT,
            TORQUE_LOCK_GAIN,
            TORQUE_LOCK_CAP,
            ENTRY_RESIST_GAIN,
            ENTRY_CHATTER,
            RECENTER_K,
            RECENTER_TIMEOUT,
            PREEMPT_SPEED_MIN,
        ];
        let gated_mask = MODE_HPATTERN | MODE_TRUCK;
        // Gear reporting knobs gated to `Mode::Truck`
        let expected_truck_only: &[u16] = &[
            DIRECT_GEAR_REPORT,
            EXTENDED_GEAR_REPORT,
            RANGE_SPLIT_REPORT_MODE,
            GEAR_MAP_MODE,
        ];
        let expected_prndl_only: &[u16] =
            &[GEAR_SELECT_REPORT, GEAR_SELECT_MAX, GEAR_SELECT_BUTTON];
        let expected_handbrake_only: &[u16] = &[HANDBRAKE_ON, HANDBRAKE_HYST];

        for row in GLOBAL_PARAMS {
            let is_gated = expected_gated.contains(&row.id);
            let is_truck_only = expected_truck_only.contains(&row.id);
            let is_prndl_only = expected_prndl_only.contains(&row.id);
            let is_handbrake_only = expected_handbrake_only.contains(&row.id);
            if is_gated {
                assert_eq!(
                    row.modes, gated_mask,
                    "{:#06x} ({}) tagged MODE_HPATTERN|MODE_TRUCK",
                    row.id, row.name
                );
            } else if is_truck_only {
                assert_eq!(
                    row.modes, MODE_TRUCK,
                    "{:#06x} ({}) tagged MODE_TRUCK",
                    row.id, row.name
                );
            } else if is_prndl_only {
                assert_eq!(
                    row.modes, MODE_PRNDL,
                    "{:#06x} ({}) tagged MODE_PRNDL",
                    row.id, row.name
                );
            } else if is_handbrake_only {
                assert_eq!(
                    row.modes, MODE_HANDBRAKE,
                    "{:#06x} ({}) tagged MODE_HANDBRAKE",
                    row.id, row.name
                );
            } else {
                assert_eq!(
                    row.modes, MODE_ALL,
                    "{:#06x} ({}) tagged MODE_ALL",
                    row.id, row.name
                );
            }
        }
    }

    #[test]
    fn detent_count_max_matches_wire_capacity() {
        let row = LANE_FIELDS
            .iter()
            .find(|f| f.field == LF_DETENT_COUNT)
            .expect("LF_DETENT_COUNT row present");
        assert_eq!(row.max, WIRE_MAX_DETENTS as f32);
    }

    #[test]
    fn function_name_returns_none_for_fn_none() {
        assert_eq!(function_name(FN_NONE), "none");
        assert_eq!(function_name(FN_FFB_STICK), "ffb-stick");
        assert_eq!(function_name(FN_RANGE_SPLIT), "range-split");
        assert_eq!(function_name(FN_REVERSE_LOCKOUT), "reverse-lockout");
        assert_eq!(function_name(42), "unknown");
    }

    #[test]
    fn function_ids_fit_bf_function_range() {
        let bf_function = BINDING_FIELDS
            .iter()
            .find(|f| f.field == BF_FUNCTION)
            .expect("BF_FUNCTION row present");
        for f in FUNCTIONS {
            assert!(
                (f.id as f32) <= bf_function.max,
                "function id {} over BF_FUNCTION max {}",
                f.id,
                bf_function.max
            );
        }
    }
}
