package com.athena.server.connectors

/** `/data.json` answers shaped like LibreHardwareMonitor's, cut down to a few sensors per device. */
object LhmFixtures {
    /** Newer version: every sensor has a SensorId and a Type. An Intel CPU with its own graphics, and an NVIDIA card. */
    val INTEL_NVIDIA = """
    {"id":0,"Text":"Sensor","Min":"Min","Value":"Value","Max":"Max","ImageURL":"","Children":[
     {"id":1,"Text":"DESKTOP","Min":"","Value":"","Max":"","ImageURL":"images_icon/computer.png","Children":[
      {"id":2,"Text":"MSI MAG Z790 TOMAHAWK","Min":"","Value":"","Max":"","ImageURL":"images_icon/mainboard.png","HardwareId":"/motherboard","Children":[
       {"id":3,"Text":"Nuvoton NCT6687D","Min":"","Value":"","Max":"","ImageURL":"images_icon/chip.png","HardwareId":"/lpc/nct6687d/0","Children":[
        {"id":4,"Text":"Temperatures","Min":"","Value":"","Max":"","ImageURL":"images_icon/temperature.png","Children":[
         {"id":5,"Text":"CPU Package","Min":"30.0 °C","Value":"99.0 °C","Max":"99.0 °C","SensorId":"/lpc/nct6687d/0/temperature/0","Type":"Temperature","ImageURL":"images/transparent.png","Children":[]}
        ]},
        {"id":6,"Text":"Fans","Min":"","Value":"","Max":"","ImageURL":"images_icon/fan.png","Children":[
         {"id":7,"Text":"CPU Fan","Min":"800 RPM","Value":"900 RPM","Max":"1200 RPM","SensorId":"/lpc/nct6687d/0/fan/0","Type":"Fan","ImageURL":"images/transparent.png","Children":[]}
        ]}
       ]}
      ]},
      {"id":8,"Text":"Intel Core i7-14700K","Min":"","Value":"","Max":"","ImageURL":"images_icon/cpu.png","HardwareId":"/intelcpu/0","Children":[
       {"id":9,"Text":"Voltages","Min":"","Value":"","Max":"","ImageURL":"images_icon/voltage.png","Children":[
        {"id":10,"Text":"CPU Core","Min":"0.700 V","Value":"1.200 V","Max":"1.350 V","SensorId":"/intelcpu/0/voltage/0","Type":"Voltage","ImageURL":"images/transparent.png","Children":[]}
       ]},
       {"id":11,"Text":"Powers","Min":"","Value":"","Max":"","ImageURL":"images_icon/power.png","Children":[
        {"id":12,"Text":"CPU Cores","Min":"5.0 W","Value":"58.1 W","Max":"200.0 W","SensorId":"/intelcpu/0/power/1","Type":"Power","ImageURL":"images/transparent.png","Children":[]},
        {"id":13,"Text":"CPU Package","Min":"10.0 W","Value":"65.3 W","Max":"253.0 W","SensorId":"/intelcpu/0/power/0","Type":"Power","ImageURL":"images/transparent.png","Children":[]}
       ]},
       {"id":14,"Text":"Temperatures","Min":"","Value":"","Max":"","ImageURL":"images_icon/temperature.png","Children":[
        {"id":15,"Text":"Core Max","Min":"30.0 °C","Value":"61.0 °C","Max":"90.0 °C","SensorId":"/intelcpu/0/temperature/1","Type":"Temperature","ImageURL":"images/transparent.png","Children":[]},
        {"id":16,"Text":"CPU Package","Min":"30.0 °C","Value":"58.0 °C","Max":"88.0 °C","SensorId":"/intelcpu/0/temperature/0","Type":"Temperature","ImageURL":"images/transparent.png","Children":[]}
       ]}
      ]},
      {"id":17,"Text":"Intel(R) UHD Graphics 770","Min":"","Value":"","Max":"","ImageURL":"images_icon/intel.png","HardwareId":"/gpu-intel-integrated/0","Children":[
       {"id":18,"Text":"Powers","Min":"","Value":"","Max":"","ImageURL":"images_icon/power.png","Children":[
        {"id":19,"Text":"GPU Power","Min":"0.0 W","Value":"4.0 W","Max":"9.0 W","SensorId":"/gpu-intel-integrated/0/power/0","Type":"Power","ImageURL":"images/transparent.png","Children":[]}
       ]}
      ]},
      {"id":20,"Text":"NVIDIA GeForce RTX 4070","Min":"","Value":"","Max":"","ImageURL":"images_icon/nvidia.png","HardwareId":"/gpu-nvidia/0","Children":[
       {"id":21,"Text":"Powers","Min":"","Value":"","Max":"","ImageURL":"images_icon/power.png","Children":[
        {"id":22,"Text":"GPU Package","Min":"12.0 W","Value":"31.5 W","Max":"200.0 W","SensorId":"/gpu-nvidia/0/power/0","Type":"Power","ImageURL":"images/transparent.png","Children":[]}
       ]},
       {"id":23,"Text":"Temperatures","Min":"","Value":"","Max":"","ImageURL":"images_icon/temperature.png","Children":[
        {"id":24,"Text":"GPU Core","Min":"30.0 °C","Value":"44.0 °C","Max":"70.0 °C","SensorId":"/gpu-nvidia/0/temperature/0","Type":"Temperature","ImageURL":"images/transparent.png","Children":[]},
        {"id":25,"Text":"GPU Hot Spot","Min":"35.0 °C","Value":"52.0 °C","Max":"82.0 °C","SensorId":"/gpu-nvidia/0/temperature/2","Type":"Temperature","ImageURL":"images/transparent.png","Children":[]}
       ]},
       {"id":26,"Text":"Load","Min":"","Value":"","Max":"","ImageURL":"images_icon/load.png","Children":[
        {"id":27,"Text":"GPU Board Power","Min":"5.0 %","Value":"15.0 %","Max":"99.0 %","SensorId":"/gpu-nvidia/0/load/9","Type":"Load","ImageURL":"images/transparent.png","Children":[]}
       ]}
      ]}
     ]}
    ]}
    """.trimIndent()

    /**
     * Older version: names and icons only. A Ryzen with its own graphics, listed before the Radeon card. AMD CPUs call
     * the package power just "Package". Decimals are commas, as on a German or French Windows.
     */
    val AMD_NAMES_ONLY = """
    {"id":0,"Text":"Sensor","Children":[
     {"id":1,"Text":"PC","Children":[
      {"id":2,"Text":"AMD Ryzen 7 7800X3D","Children":[
       {"id":3,"Text":"Powers","Children":[
        {"id":4,"Text":"Core #1 (SMU)","Children":[],"Min":"0,1 W","Value":"3,2 W","Max":"9,0 W","ImageURL":"images/transparent.png"},
        {"id":5,"Text":"Package","Children":[],"Min":"20,0 W","Value":"45,5 W","Max":"88,0 W","ImageURL":"images/transparent.png"}
       ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/power.png"},
       {"id":6,"Text":"Temperatures","Children":[
        {"id":7,"Text":"CCD1 (Tdie)","Children":[],"Min":"30,0 °C","Value":"49,0 °C","Max":"80,0 °C","ImageURL":"images/transparent.png"},
        {"id":8,"Text":"Core (Tctl/Tdie)","Children":[],"Min":"35,0 °C","Value":"52,3 °C","Max":"85,0 °C","ImageURL":"images/transparent.png"}
       ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/temperature.png"}
      ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/cpu.png"},
      {"id":9,"Text":"AMD Radeon(TM) Graphics","Children":[
       {"id":10,"Text":"Powers","Children":[
        {"id":11,"Text":"GPU Package","Children":[],"Min":"1,0 W","Value":"38,0 W","Max":"40,0 W","ImageURL":"images/transparent.png"}
       ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/power.png"},
       {"id":12,"Text":"Temperatures","Children":[
        {"id":13,"Text":"GPU Core","Children":[],"Min":"1,0 °C","Value":"47,0 °C","Max":"60,0 °C","ImageURL":"images/transparent.png"}
       ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/temperature.png"}
      ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/ati.png"},
      {"id":14,"Text":"AMD Radeon RX 7800 XT","Children":[
       {"id":15,"Text":"Powers","Children":[
        {"id":16,"Text":"GPU Core","Children":[],"Min":"5,0 W","Value":"11,0 W","Max":"220,0 W","ImageURL":"images/transparent.png"},
        {"id":17,"Text":"GPU Package","Children":[],"Min":"9,0 W","Value":"18,0 W","Max":"260,0 W","ImageURL":"images/transparent.png"}
       ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/power.png"},
       {"id":18,"Text":"Temperatures","Children":[
        {"id":19,"Text":"GPU Core","Children":[],"Min":"30,0 °C","Value":"41,0 °C","Max":"70,0 °C","ImageURL":"images/transparent.png"}
       ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/temperature.png"}
      ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/ati.png"}
     ],"Min":"","Value":"","Max":"","ImageURL":"images_icon/computer.png"}
    ],"Min":"Min","Value":"Value","Max":"Max","ImageURL":""}
    """.trimIndent()
}
