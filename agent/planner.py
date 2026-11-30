from dataclasses import dataclass
from config.settings import (
    UMBRAL_APROBACION, UMBRAL_PREFERENTE, UMBRAL_FRAUDE,
)


@dataclass
class Accion:
    tipo: str
    razon: str


def decidir_accion(estado: dict) -> Accion:
    
    
    if not estado.get("elegible", True):
        return Accion("escalar", estado.get("razon", "No elegible"))

    
    if estado.get("monto", 0) > UMBRAL_APROBACION:
        return Accion(
            "solicitar_aprobacion",
            f"Monto ${estado['monto']:,} > ${UMBRAL_APROBACION:,}",
        )

    
    if estado.get("devoluciones_previas", 0) >= UMBRAL_FRAUDE:
        return Accion(
            "escalar_fraude",
            f"{estado['devoluciones_previas']} devoluciones en 90 días",
        )

    
    if (
        estado.get("cliente_recurrente")
        and estado.get("monto", 0) < UMBRAL_PREFERENTE
    ):
        return Accion("aprobar_preferente", "Cliente recurrente, monto bajo")

    
    if estado.get("falta_info"):
        return Accion("solicitar_info", "Falta comprobante o descripción")

    
    return Accion("aprobar_estandar", "Caso estándar dentro de política")


def construir_estado(pedido: dict, validacion: dict, motivo: str = "") -> dict:
    """Arma el estado que consume decidir_accion soportando datos reales y tests."""
    historial = pedido.get("historial_previo")
    if historial is None:
        historial = pedido.get("historial_cliente", [])

    motivo_efectivo = (motivo or "").strip() or str(
        pedido.get("motivo_devolucion") or ""
    ).strip()

    return {
        "elegible": validacion.get("elegible", False),
        "razon": validacion.get("razon", ""),
        "monto": pedido.get("monto", 0),
        "devoluciones_previas": pedido.get("devoluciones_previas_90d", 0),
        "cliente_recurrente": len(historial or []) > 0,
        "falta_info": not bool(motivo_efectivo),
    }