// Fuente: libro/31-analisis-malware.md
import "pe"

rule LAB_Loader_UpdDll_Campana_Facturas
{
    meta:
        author      = "Equipo de Análisis - Laboratorio"
        date        = "2026-12-07"
        description = "Loader DLL de la campaña de facturas falsas (upd.dll)"
        reference   = "INC-0412"
        tlp         = "TLP:GREEN"
    strings:
        $s1 = "update-cdn-check.com" ascii wide
        $s2 = "/api/v2/beacon" ascii
        $s3 = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Upd/1.0" ascii
        $mutex = "Global\\UpdSync_7f3a" ascii wide
        $hex_xor = { 8B 45 ?? 33 C1 89 45 ?? 83 C1 01 3B CA 72 ?? }   // bucle XOR característico
    condition:
        uint16(0) == 0x5A4D and                 // "MZ"
        pe.is_dll() and
        filesize < 2MB and
        pe.exports("Start") and
        ( 2 of ($s*) or ($mutex and $hex_xor) )
}
